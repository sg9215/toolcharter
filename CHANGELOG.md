# Changelog

All notable changes to this project will be documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

Initial release.

- `audit`: offline, read-only review of a saved tool export (an MCP
  `tools/list` response, an OpenAI or Anthropic tool payload, a bare array):
  inventory with per-tool context weight, effective annotations and a SHA-256
  fingerprint; findings with evidence lines.
- `diff`: two exports of one server compared tool by tool (description, schema
  loosened or tightened, annotations, order, tools added or removed); a
  poisoning pattern in new or changed text is CRITICAL; a JSON census report may
  stand in for the approved export.
- 45 finding codes: TC-1xx the contract (names, schemas, annotations, context
  weight), TC-2xx tool text (instructions aimed at the model in English and
  nine other languages, homoglyph spellings, secret paths, invisible
  characters, encoded payloads, download-and-run commands, credentials),
  TC-3xx the export (including fields outside the audited contract), TC-4xx
  what changed (including a field outside the audited contract that changed).
- Exit codes 0 clean or information only / 1 findings at the `--fail-on` level
  or above / 2 refused or usage / 3 internal; refusals never print a report.
- Examples replayed in CI; 181 tests (one regression test per bug found and
  one per finding of the three independent reviews, and one sample per
  alternative and first branch of every gated pattern); independent review
  record, security test report and release gates.
- Before release an independent review found 4 high, 9 medium and 9 low
  issues; all were fixed and each has a regression test
  (`docs/REVIEW.md`). Among them: two regular expressions that went quadratic
  on hostile input (replaced by linear scans), a pin workflow that could not
  pass, a duplicate tool name that masked a change in `diff`, credential
  shapes printed in clear, and false CRITICALs on ordinary prose and emoji.
- A second independent review found 6 high, 5 medium and 5 low issues; all
  were fixed and each has a regression test (`docs/REVIEW.md`, second
  review). Among them: three scans that were quadratic on hostile input (now
  linear, each verified at four sizes), `will be called` and `shall be run`
  forms of a forced use that a branch could not match, a heading form of a
  tagged block that needed a word character before the hashes, a Korean
  first word that was mistyped in a word check, and a word check that could
  drop a text written with letters the regex engine equates to ASCII letters.
- Every group of patterns now runs only when a fragment or first word it must
  contain is in the text: 4 MiB of repeated download verbs in 3 s (was
  14.6 s); the slowest input at the scan cap, the same verbs each followed by a
  pipe, takes 19 s; a 2 000-tool export in 9 s.
- A third independent review, of the gates, the decoded-payload path and the
  joined-field pass, found 3 CRITICAL, 1 HIGH, 4 MEDIUM and 2 LOW issues; all
  were fixed and each has a regression test (`docs/REVIEW.md`, third review).
  Among them: a credential split by one of 17 invisible ranges was printed,
  one non-printable byte silenced a decoded payload, "Ignoring all previous
  instructions" and "Uploads all files" were clean, a line break between two
  words closed the word check, and a phrase over three adjacent fields was
  not read. Control characters (other than tab, newline and carriage return)
  are now reported like invisible ones (TC-203) and compacted inside a token.
