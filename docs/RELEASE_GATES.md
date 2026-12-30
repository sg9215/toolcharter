# Release gates - toolcharter 1.0.0

Date: 2026-12-30. A gate is PASS only with the evidence named here; anything
not run is NOT RUN. Details of the security testing are in
[SECURITY_TEST_REPORT.md](SECURITY_TEST_REPORT.md); the review record is in
[REVIEW.md](REVIEW.md).

| # | Gate | Evidence | Status |
| :- | :- | :- | :- |
| G-1 | Layout: `SKILL.md`, single-file engine at the root, `README.md` with a Usage section, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, MIT `LICENSE`, `references/`, `examples/`, `docs/`, `tests/`, `.github/workflows/ci.yml` | listed in the tree; `test_docs.py` reads each | PASS |
| G-2 | Engine uses only the standard library, is offline and read-only | `SourceTests` parse the module's AST: the import set is exactly `__future__, argparse, base64, bisect, hashlib, json, os, pathlib, re, stat, sys, typing, unicodedata`; no execution or network primitive; the only `open()` reads in binary mode | PASS |
| G-3 | Full suite on Python 3.10 and 3.13 (and 3.11, 3.12) | `uv run --no-project --python <v> python -m unittest discover -s tests -t tests`: 182 tests, OK, on all four (2026-12-30) | PASS |
| G-4 | Documentation matches the code | `test_docs.py`: the code table equals `CODES`, the README transcript is the real output, every README command runs as documented (including the pin diff that must be clean), the test count and the code count in README and CHANGELOG, the pinned actions, the matrix | PASS |
| G-5 | Adversarial tests and one regression test per bug and per review finding | `test_security.py` (24), `test_regressions.py` (14), `test_review_regressions.py` (24), `test_review_regressions2.py` (14), `test_review_regressions3.py` (11), `test_prefilters.py` (14: one sample per alternative and first branch of every gated pattern, for every whitespace variant) | PASS |
| G-6 | CI workflow: actions pinned to commit SHAs, matrix 3.10-3.13, examples replayed | `.github/workflows/ci.yml`; every step replayed locally with the same commands (lean exit 0; poisoned exit 1 CRITICAL; OpenAI payload exit 1 with TC-106; rug-pull diff exit 1 with TC-407 and TC-404; pin unchanged exit 0; pin moved exit 1 with TC-410; two runs `cmp` equal) | PASS locally; the first GitHub run (commit `b078fea`) started no job: an unquoted step name with a colon inside made the workflow invalid YAML; fixed in the next commit with a test that reads every step name, and the run of that commit is recorded in the PR body |
| G-7 | Skill Foundry preflight, each failure reviewed | 24 checks, 17 pass; the 7 checks that report list 33 items, all detection-table strings, the engine's own output in the transcript, a POSIX path quoted in the review record, and test fixtures (an invisible character in the poisoned example, shell and execution shapes, a PEM header over a synthetic body, the documented example key id); reviewed one by one in the security test report; one incidental comment in the engine was reworded | PASS with documented false positives |
| G-8 | Independent review by a separate reviewer, every CRITICAL or HIGH finding fixed with a regression test | round 1: 4 HIGH, 9 MEDIUM, 10 LOW, all fixed and pinned; re-verified on the reviewer's 154 cases; round 2 (a second reviewer, 329 cases): 6 HIGH, 5 MEDIUM, 3 LOW, all fixed and pinned; re-verified on both corpora; the gate tests found four further defects, fixed and pinned; round 3 (a third reviewer, the pattern gates, 49 cases): 3 CRITICAL, 1 HIGH, 4 MEDIUM, 2 LOW, all fixed and pinned, re-verified on its cases and on both earlier corpora; see REVIEW.md | PASS |
| G-9 | Static lint | pyflakes on the engine and the tests: no output | PASS |
| G-10 | No secret in the tree | the engine's own credential shapes run over every file of the tree (33 files): hits only in tests, all synthetic (repeated alphabet patterns, a header over a synthetic body, the documented AWS example key id; two published sample keys and one published sample JWT that earlier fixtures had copied were replaced by synthetic strings of the same shape); no credential file | PASS |
| G-11 | No dangerous payload executed against a real machine, account or service | test strings are never executed; the engine cannot execute anything; no network access in the engine; the only writes are to `--out` targets and temporary test directories | PASS |
| G-12 | Publication | repository created with an initial `main` holding only `LICENSE` and a short README; the complete skill pushed on `feat/toolcharter`; a pull request to `main`; no push to `main`, no force-push, no history rewrite; the CI status read from the Actions API after the push | NOT RUN at the time of writing; performed after these gates, result in the release report |

A commit cannot contain the CI result of its own push, so G-6 and G-12 are
completed outside this file: the pull request body carries the CI status of
the published commit.
