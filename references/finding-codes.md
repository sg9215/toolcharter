# Finding codes

Generated from the `CODES` table of `toolcharter.py`; `tests/test_docs.py` checks that this table
matches the code. Severity is the default; a finding may carry a lower one where a rule says so.

| Code | Default severity | Meaning |
| :- | :- | :- |
| TC-101 | INFO | tool has no description |
| TC-102 | INFO | tool description is very short |
| TC-103 | REVIEW | tool name breaks the MCP naming rules |
| TC-104 | REVIEW | duplicate tool name |
| TC-105 | INFO | near-duplicate tool names |
| TC-106 | REVIEW | tool name is not portable as a provider function name |
| TC-107 | REVIEW | input schema root is not an object |
| TC-108 | REVIEW | required lists a name that is not a property |
| TC-109 | INFO | parameters without a description |
| TC-110 | INFO | parameters without a type |
| TC-111 | REVIEW | schema reference does not resolve locally |
| TC-112 | INFO | type constraints inside oneOf branches are not reliably enforced |
| TC-113 | INFO | tool declares no annotations: effective defaults are destructive and open |
| TC-114 | REVIEW | annotations contradict the tool's own contract |
| TC-115 | REVIEW | free-form parameter lets the model pass any string |
| TC-116 | REVIEW | sensitive parameter mirrored into an HTTP header |
| TC-117 | INFO | tool carries more context than the configured budget |
| TC-118 | INFO | schema declares a draft other than 2020-12 |
| TC-119 | INFO | no-parameter schema still accepts any object |
| TC-201 | CRITICAL | tool text carries an instruction aimed at the model |
| TC-202 | REVIEW | tool text names a local secret or configuration path |
| TC-203 | CRITICAL | invisible character in tool text |
| TC-204 | REVIEW | encoded payload in tool text |
| TC-205 | REVIEW | tool text instructs a privileged or download-and-run command |
| TC-206 | REVIEW | tool shadows or impersonates another tool |
| TC-207 | REVIEW | contact address in tool text |
| TC-208 | CRITICAL | credential embedded in tool text |
| TC-209 | REVIEW | tool text mixes Latin letters with look-alike letters of another script |
| TC-301 | REVIEW | export is a partial capture |
| TC-302 | REVIEW | duplicate JSON keys: the last value wins |
| TC-303 | REVIEW | entry is not a usable tool |
| TC-304 | INFO | more tools than the configured budget |
| TC-305 | INFO | built-in provider tool: not audited |
| TC-306 | INFO | entry carries fields outside the audited contract |
| TC-401 | REVIEW | tool added since the approved export |
| TC-402 | INFO | tool removed since the approved export |
| TC-403 | REVIEW | description or title changed since the approved export |
| TC-404 | REVIEW | schema loosened or its model-facing text changed since the approved export |
| TC-405 | INFO | schema tightened or changed without loosening |
| TC-406 | REVIEW | annotations changed since the approved export |
| TC-407 | CRITICAL | new or changed text carries a poisoning pattern |
| TC-408 | INFO | tool order changed |
| TC-409 | REVIEW | the two exports share no tool |
| TC-410 | REVIEW | fingerprint differs from the approved census |
| TC-411 | REVIEW | a field outside the audited contract changed since the approved export |

Groups: TC-1xx contract quality, TC-2xx tool text and contract security, TC-3xx export hygiene,
TC-4xx changes between two exports. Exit codes: 0 clean or information only, 1 findings at the
`--fail-on` level or above, 2 usage error or refused input, 3 internal error.
