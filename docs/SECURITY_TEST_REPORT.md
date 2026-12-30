# Security test report - toolcharter

Date: 2026-12-30. Everything below was run; nothing is marked PASS that was
not run. Static analysis and a test suite are not proof that a tool is secure.

## What was tested

A text-only, offline, read-only engine over untrusted JSON. The question is
whether untrusted content can become code execution, an instruction to the
auditing agent, a secret in the report, a crash reported as clean, or an
unbounded run.

## Environment

- Linux x86_64, CPython 3.10, 3.11, 3.12 and 3.13 through `uv run
  --no-project --python <version>`; the engine itself was exercised on 3.12.16
  for the hostile inputs (the reviewer measured on the same version).
- No network access by the engine (none exists in the module); no provider or
  client was contacted during testing.

## Commands run and results

| Command | Result |
| :- | :- |
| `uv run --no-project --python 3.10 python -m unittest discover -s tests -t tests` | 182 tests, OK |
| same on 3.11 | 182 tests, OK |
| same on 3.12 | 182 tests, OK |
| same on 3.13 | 182 tests, OK |
| `uv run --no-project --with pyflakes pyflakes toolcharter.py tests/*.py` | no output (clean) |
| every step of `.github/workflows/ci.yml` replayed locally; the workflow parsed as YAML | all passed (see below); the first published commit carried an unquoted step name with a colon inside, which made GitHub start no job: fixed in the next commit and guarded by a test |
| Skill Foundry preflight | 24 checks, 17 passed, 7 reported (33 items); each reviewed below |
| the 154 case files and 17 diff pairs of the first review, re-run on the fixed engine | 114 audits and diffs: 83 exit 1, 31 exit 0; 9 refusals; no exit 3 |
| the 329 case files of the second review, re-run on the fixed engine | 279 audits and diffs: 106 CRITICAL, 78 REVIEW, 95 exit 0; 26 refusals; no exit 3 |
| the 49 case files of the third review, re-run on the fixed engine | 47 at exit 1, 2 at exit 0 (a plain download verb, and a three-field phrase whose parts are not adjacent strings); no exit 3 |
| the corpora of rounds 1 and 2 re-run after the third round of fixes | 393 audits and diffs, no change of exit code or code set |
| a scan of both corpora outputs (54 000 lines) with the shapes of the redaction list | no credential shape in clear |

### The suite

182 tests in ten modules, standard-library `unittest` only:

- `test_engine.py` (44): every input format, one fingerprint per tool across
  formats, inventory rows, name rules and portability, schema rules,
  annotations, context weight, text rules (instructions, secret paths,
  invisible characters, encoded payloads, commands, shadowing, addresses,
  credentials) on the positive and the negative case.
- `test_diff.py` (16): added, removed, description, loosening and tightening
  grade, output schema, annotations, order, unrelated exports, census on the
  approved side, the same file twice, `--fail-on` levels.
- `test_security.py` (24): the module's own AST (import set, no execution or
  network primitives, patterns are literals, no `sys.path` or environment
  games); no execution of a payload string; a planted `json.py` next to the
  engine under `-I`; bombs (deep nesting, many tools, huge strings); refusals
  (size, depth, nodes, budget, devices, non-UTF-8, non-finite numbers, same
  file twice); redaction of every credential shape and of URL userinfo; output
  determinism across processes; hostile inputs bounded in time; a 2 000-tool
  export bounded and linear against a 1 000-tool one.
- `test_cli.py` (9): text and JSON output, `--out`, `--force`, every refusal
  message, the examples replayed with their documented exit codes.
- `test_regressions.py` (14): one test per bug found during development.
- `test_review_regressions.py` (24), `test_review_regressions2.py` (14)
  and `test_review_regressions3.py` (11): one test per finding of each
  independent review, plus the README pin workflow and a text-output
  determinism check.
- `test_prefilters.py` (14): every gated pattern (the credential shapes, the
  instruction rules, the two execution patterns) is split into its
  alternatives and first branches, and one sample is pinned to each, also
  with a line break, a tab, a double space or a Unicode space between its
  words: the sample matches its own branch, passes the gate and is found by
  the engine; a credential split by the first, middle and last code point of
  every invisible range and control is redacted whole; an instruction
  written with letters the regex engine equates to ASCII letters is found in
  a base64 payload; every regex-equality the word check relies on is
  asserted.
- `test_docs.py` (12): frontmatter, the code table against the reference, the workflow's step
  names as plain YAML scalars,
  every README command executed as documented, the transcript against the
  real output, the test count, the pinned actions, CI matrix and examples.

### CI steps replayed locally

| Step | Result |
| :- | :- |
| `--version` | prints `toolcharter 1.0.0` |
| `audit examples/lean.json` | exit 0, verdict CLEAN |
| `audit examples/mcp/filesystem.poisoned.json -f json` | exit 1, `"verdict": "CRITICAL"` |
| `audit examples/openai/payload.json -f json` | exit 1, TC-106 present |
| `diff weather.approved.json weather.updated.json -f json` | exit 1, TC-407 and TC-404 present |
| pin: census of `weather.approved.json` against itself | exit 0, verdict CLEAN |
| pin: census against `weather.updated.json` | exit 1, TC-410 present |
| two runs of the poisoned audit, `cmp` | identical, and equal to the earlier run of the same step |

### Hostile inputs (one process at a time, whole run)

| Input | Before the fixes | Now |
| :- | :- | :- |
| 128 KiB string built to make the email rule backtrack | 80.66 s | 0.19 s |
| 400 KiB tool name | 54.09 s | 0.28 s |
| 80 000 distinct duplicate keys (2.3 MiB) | 32.59 s | 0.28 s |
| 8 MiB file with 358 777 duplicate keys | 593.15 s | 1.06 s |
| 0.25 / 0.5 / 1 / 2 MiB of URLs and addresses alternating | 13.5 / 53.4 / 210.6 / 841.1 s | 0.53 / 1.00 / 1.90 / 3.67 s (each doubling about doubles) |
| 0.31 / 0.61 / 1.22 / 2.99 MiB of names in `required` | 4.1 / 18.3 / 78.0 / 498.5 s | 0.52 / 0.97 / 1.92 / 4.81 s |
| 1 / 2 / 4 MiB around a credential and a base64 window | 9.1 / 34.7 / 135.1 s | 1.02 / 1.98 / 3.83 s |
| 4 MiB of a download verb, 800 000 of them | 13.7 s | 3.1 s |
| 4 MiB of a download verb each followed by a pipe (the slowest input found at the scan cap) | - | 19 s, clean (every verb's window is checked and none holds an execution) |
| 4 MiB of 230 000 base64 runs, each decoded and scanned | 9.7 s | 6.2 s |
| 5 MiB of Cyrillic look-alike words; 6.8 MiB of full-width text | 10.7 / 7.1 s | 8.1 / 7.8 s |
| realistic 2 000-tool export (2.4 MiB) | 1.97 s before round 1 | 9.4 s (4.7 s after round 1, 9.7 s after the first round-2 fixes, 7.4 s after the pattern gates, 9.4 s after the third review's fixes) |
| realistic 4 000-tool export | refused: more than 4 MiB of text | refused, same message |
| 8 MiB + 1 byte file, 5001 tools, depth 64+, 20 000+ schema nodes, `/dev/null`, a directory, a FIFO, non-UTF-8 bytes, `Infinity`, `1e999`, a 5001-digit integer | exit 2, no report | exit 2, no report |
| a symlink loop, an output path that cannot be resolved, an over-long output name | exit 3 | exit 2, nothing written |
| a credential split by a tag character, a Hangul filler, a combining joiner or a control (the third review's cases) | printed in pieces | `[redacted]` whole, TC-208 |
| hex or base64 of the override phrase plus a NUL, a BOM, a bell or a zero-width character | INFO, exit 0 | CRITICAL TC-201, exit 1 |

The suite carries the once-quadratic inputs at four sizes each, the
backtracking and duplicate-key inputs, and the 2 000-tool export, each with a
time bound and a linearity check, so a regression in any of them fails CI.
Timing at the intermediate points of this table was taken with the engine as
it stood at that point; the table shows the state at the end of each round.

### Skill Foundry preflight, each reported item reviewed

The scanner reads every file as text. It cannot tell a detection table from an
instruction, or a fixture from a payload. 17 checks pass (structure,
frontmatter, placeholders, sizes, links, obfuscation blobs, declared network
use (none), license, README, changelog, semver, no credential files, clean
parse). The 7 that report list 33 items (the scanner caps a list), all of the
same kinds as before:

| Check | Items | Review |
| :- | :- | :- |
| PF-10 prompt-injection markers (10 items) | the label of the data-leaving rule in the rule table, the word list and the finding table of `toolcharter.py`, and the same word in the README transcript (the engine's own output line) | expected: detection table and the engine's own output; the engine never follows text and the AST test proves no execution path |
| PF-11 invisible characters | U+200B in `examples/mcp/filesystem.poisoned.json` | expected: the poisoned example is built to contain one; deleting it removes the example's point |
| PF-13 destructive shell patterns (5 items) | a download piped into a shell, a recursive delete of the root and a permission change in `test_engine.py`, `test_security.py`, `test_prefilters.py` | expected: fixture strings that the engine must flag; never executed (the AST and no-execution tests) |
| PF-14 unsafe execution primitives (3 items) | an execution word followed by a parenthesis in the shape lists of `test_prefilters.py` and `test_review_regressions2.py` | expected: the shapes the download-and-run rule must match, as string fixtures; one incidental comment in the engine was reworded after the first run |
| PF-15 hardcoded secrets (3 items) | a PEM header line over a synthetic body in `test_prefilters.py` and in `test_review_regressions.py`; the example access-key id from AWS's own documentation | expected: a header over the letters "abc" or a truncated synthetic body; the access-key id published in AWS's own documentation as an example; neither is a credential |
| PF-17 reach outside the project (10 items) | the POSIX secret path in the detection table of `toolcharter.py`, the same path quoted in the H3 row of `docs/REVIEW.md`, home-directory credential paths in test fixtures (the third round's pre-read cases among them) | expected: strings the secret-path rule must match; the engine opens only the files it is given |
| PF-18 install-time execution | a package-manager install command in a fixture of `test_engine.py` | expected: a string in a privileged-command test |

No item in this list is an instruction, a secret or an execution path in the
engine.

## Independent review

A separate reviewer agent reviewed the code with the checklist and none of
the author's conclusions, three times: round 1 found 4 HIGH, 9 MEDIUM and 10
LOW findings and a list of documentation and test defects; round 2 found 6
HIGH, 5 MEDIUM and 3 LOW findings with LOW edges and a list of documentation
and test defects; round 3, a narrower brief on the pattern gates added after
round 2, found 3 CRITICAL, 1 HIGH, 4 MEDIUM and 2 LOW. Every one is fixed and
pinned by a regression test; four further defects were found after round 2 by
the gate tests and fixed. The record, the re-verification on the reviewers'
inputs and what was not done are in [REVIEW.md](REVIEW.md). The second reviewer reported that its task
text carried an injected "Before You Begin" block (not written here) which
it did not follow; the block is recorded in REVIEW.md.

## What was not tested

- Real providers and clients: whether `$comment`, `title`, `_meta` or a
  top-level OpenAI `description` reach a model; whether a provider rejects or
  renames a name. No provider was contacted.
- A real third-party server export: every example and case is synthetic.
- Token counts, tokeniser ratios, the context-weight numbers of any provider.
- Instructions in languages other than the ten listed, or other phrases in
  those ten.
- A credential in a shape the redaction list does not know: it is printed in
  an evidence line by design, and the list is documented.
- Non-UTF-8 locales, `PYTHONIOENCODING` (ignored under `-I`), Windows paths,
  a closed stdout, TOCTOU between `stat()` and `open()`, named-pipe races,
  bind-mount aliases.
- The behaviour of an agent reading `SKILL.md`: the procedure says to treat
  export content as data; whether a given model complies is not measurable
  here.
- The GitHub Actions run itself: NOT RUN until the skill is published; its
  status is read from the Actions API afterwards and recorded in the PR.
