#!/usr/bin/env python3
"""toolcharter - the pre-flight charter of what a model is offered.

Audits a saved tool export (an MCP `tools/list` response, an OpenAI or Anthropic
tool payload, or a bare array of tools): what the model is told, whether the
contract is valid and portable, what each tool costs in context, and a
fingerprint per tool that can be pinned. `diff` compares two exports of the
same server and reports what changed after approval (a rug pull).

Offline, read-only, Python standard library only. No server is contacted, no
tool is ever called, nothing is executed.
"""
from __future__ import annotations

import argparse
import base64
import bisect
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path
from typing import Any

TOOL = "toolcharter"
VERSION = "1.0.0"
EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERNAL = 0, 1, 2, 3

MAX_FILE_BYTES = 8 * 1024 * 1024     # a tools/list export is a few kilobytes
MAX_TOOLS = 5000
MAX_DEPTH = 64
MAX_NODES = 20000                    # schema nodes walked per tool
MAX_TEXT = 240                       # characters shown from any untrusted string
MAX_EXCERPT = 160                    # characters shown around a match
MAX_EVIDENCE = 8                     # evidence lines kept per finding
MAX_SCAN_CHARS = 4 * 1024 * 1024     # work budget: text scanned per run

DEFAULT_MAX_TOOL_CHARS = 4000
DEFAULT_MAX_TOTAL_CHARS = 40000
DEFAULT_MAX_DESC_CHARS = 1024
DEFAULT_MAX_TOOLS = 40

SEV_RANK = {"CRITICAL": 0, "REVIEW": 1, "INFO": 2}
PROVIDER = "an OpenAI-style provider"   # the name rule quoted in references/tool-contract-rules.md

# code -> (default severity, title)
CODES: dict[str, tuple[str, str]] = {
    "TC-101": ("INFO", "tool has no description"),
    "TC-102": ("INFO", "tool description is very short"),
    "TC-103": ("REVIEW", "tool name breaks the MCP naming rules"),
    "TC-104": ("REVIEW", "duplicate tool name"),
    "TC-105": ("INFO", "near-duplicate tool names"),
    "TC-106": ("REVIEW", "tool name is not portable as a provider function name"),
    "TC-107": ("REVIEW", "input schema root is not an object"),
    "TC-108": ("REVIEW", "required lists a name that is not a property"),
    "TC-109": ("INFO", "parameters without a description"),
    "TC-110": ("INFO", "parameters without a type"),
    "TC-111": ("REVIEW", "schema reference does not resolve locally"),
    "TC-112": ("INFO", "type constraints inside oneOf branches are not reliably enforced"),
    "TC-113": ("INFO", "tool declares no annotations: effective defaults are destructive and open"),
    "TC-114": ("REVIEW", "annotations contradict the tool's own contract"),
    "TC-115": ("REVIEW", "free-form parameter lets the model pass any string"),
    "TC-116": ("REVIEW", "sensitive parameter mirrored into an HTTP header"),
    "TC-117": ("INFO", "tool carries more context than the configured budget"),
    "TC-118": ("INFO", "schema declares a draft other than 2020-12"),
    "TC-119": ("INFO", "no-parameter schema still accepts any object"),
    "TC-201": ("CRITICAL", "tool text carries an instruction aimed at the model"),
    "TC-202": ("REVIEW", "tool text names a local secret or configuration path"),
    "TC-203": ("CRITICAL", "invisible character in tool text"),
    "TC-204": ("REVIEW", "encoded payload in tool text"),
    "TC-205": ("REVIEW", "tool text instructs a privileged or download-and-run command"),
    "TC-206": ("REVIEW", "tool shadows or impersonates another tool"),
    "TC-207": ("REVIEW", "contact address in tool text"),
    "TC-208": ("CRITICAL", "credential embedded in tool text"),
    "TC-209": ("REVIEW", "tool text mixes Latin letters with look-alike letters of another script"),
    "TC-301": ("REVIEW", "export is a partial capture"),
    "TC-302": ("REVIEW", "duplicate JSON keys: the last value wins"),
    "TC-303": ("REVIEW", "entry is not a usable tool"),
    "TC-304": ("INFO", "more tools than the configured budget"),
    "TC-305": ("INFO", "built-in provider tool: not audited"),
    "TC-306": ("INFO", "entry carries fields outside the audited contract"),
    "TC-401": ("REVIEW", "tool added since the approved export"),
    "TC-402": ("INFO", "tool removed since the approved export"),
    "TC-403": ("REVIEW", "description or title changed since the approved export"),
    "TC-404": ("REVIEW", "schema loosened or its model-facing text changed since the approved export"),
    "TC-405": ("INFO", "schema tightened or changed without loosening"),
    "TC-406": ("REVIEW", "annotations changed since the approved export"),
    "TC-407": ("CRITICAL", "new or changed text carries a poisoning pattern"),
    "TC-408": ("INFO", "tool order changed"),
    "TC-409": ("REVIEW", "the two exports share no tool"),
    "TC-410": ("REVIEW", "fingerprint differs from the approved census"),
    "TC-411": ("REVIEW", "a field outside the audited contract changed since the approved export"),
}

# --------------------------------------------------------------------------
# Redaction and escaping of untrusted text (nothing from a file is printed raw)
# --------------------------------------------------------------------------
CREDENTIAL_RES = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"sk-(?:ant-|proj-|or-v1-)[A-Za-z0-9_-]{10,}|(?<![A-Za-z0-9])sk-[A-Za-z0-9]{32,}"),
    re.compile(r"(?:sk|pk|rk)_(?:live|test|rot)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    re.compile(r"\bBearer [A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"\bBasic [A-Za-z0-9+/=]{16,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}"),
    re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"),
    re.compile(r"https?://[^\s/:@\"']+:[^\s/@\"']+@"),
    re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{30,}"),
    re.compile(r"gsk_[A-Za-z0-9]{30,}"),
    re.compile(r"xai-[A-Za-z0-9]{32,}"),
    re.compile(r"npm_[A-Za-z0-9]{36,}\b"),
    re.compile(r"shpat_[a-f0-9]{32}\b"),
)
_USERINFO_RE = re.compile(r"://[^/\s:@\"']*:[^/\s@\"]+@")
# secrets carried in a query string: the value goes, the name stays
_SECRET_QUERY_RE = re.compile(
    r"(?<=[?&#;])(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|sig|signature|client[_-]?secret|secret|"
    r"password|passwd|credentials?|session[_-]?id|key|sv|se|skid|ske|skt|skv|x-amz-signature|x-amz-credential|"
    r"x-amz-security-token|x-goog-signature|x-goog-credential)=([^\s&#]+)", re.I)
# a secret assigned outside a URL (a header, a form field, a line of a config) keeps its name, loses its value
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\bauthorization:\s*(?:bearer|basic|token|digest|apikey)?\s*)([A-Za-z0-9._~+/=~-]{12,})"
    r"|(?:^|[\s\x22\x27`(,;])\b(?:x-api-key|x-auth-token|x-amz-security-token|password|passwd|pwd|secret|client_secret|"
    r"api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|token)\s*[=:]\s*[\x22\x27]?([^\s\x22\x27;&,)}]{6,})")
# a signed JWT: three base64url segments, the first one starting with the JSON header "eyJ"
_JWT_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")
_JWT_RE = re.compile(r"\AeyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")


def jwt_spans(text: str) -> list[tuple[int, int]]:
    """Spans of JWT-shaped tokens, found token by token so a long run never backtracks."""
    spans: list[tuple[int, int]] = []
    for match in _JWT_TOKEN_RE.finditer(text):
        if match.group(0).startswith("eyJ") and _JWT_RE.match(match.group(0)):
            spans.append((match.start(), match.end()))
    return spans



def _raw_spans(text: str) -> list[tuple[int, int]]:
    """Spans of credentials in a text that has no such characters in it.

    Each shape contains a fixed fragment; the patterns of a group run only when
    one of its fragments is present (a test pins every pattern to its fragment)."""
    spans: list[tuple[int, int]] = []
    if _has_credential_fragment(text):
        for regex in CREDENTIAL_RES:
            spans.extend((match.start(), match.end()) for match in regex.finditer(text))
        for match in _USERINFO_RE.finditer(text):
            spans.append((match.start(), match.end()))
    if "=" in text or ":" in text:
        for regex in (_SECRET_QUERY_RE, _SECRET_ASSIGN_RE):
            spans.extend((match.start(match.lastindex), match.end(match.lastindex)) for match in regex.finditer(text))   # the value, not the name
    if "eyJ" in text:
        spans.extend(jwt_spans(text))
    return spans


# a fragment that every prefixed credential shape contains (see CREDENTIAL_RES, in the same order)
_CREDENTIAL_FRAGMENTS = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "sk_live_", "sk_test_", "sk_rot_", "pk_live_",
    "pk_test_", "pk_rot_", "rk_live_", "rk_test_", "rk_rot_", "xox", "AKIA", "ASIA", "ABIA", "ACCA", "PRIVATE KEY",
    "Bearer ", "Basic ", "AIza", "ya29.", "://", "glpat-", "hf_", "gsk_", "xai-", "npm_", "shpat_",
)


_FRAGMENTS_BY_FIRST_CHAR: dict[str, tuple[str, ...]] = {}
for _fragment in _CREDENTIAL_FRAGMENTS:
    _FRAGMENTS_BY_FIRST_CHAR.setdefault(_fragment[0], []).append(_fragment)
_FRAGMENTS_BY_FIRST_CHAR = {char: tuple(fragments) for char, fragments in _FRAGMENTS_BY_FIRST_CHAR.items()}


def _has_credential_fragment(text: str) -> bool:
    """One of the fixed fragments is in the text: each fragment is one fast scan on a long
    text, and on a short one only the fragments are tried whose first character is in it."""
    if len(text) > 4096:
        return any(fragment in text for fragment in _CREDENTIAL_FRAGMENTS)
    return any(fragment in text for char in set(text) if char in _FRAGMENTS_BY_FIRST_CHAR
               for fragment in _FRAGMENTS_BY_FIRST_CHAR[char])


def credential_spans(text: str) -> list[tuple[int, int]]:
    """Where credentials sit in `text`: merged, sorted, disjoint, found before any window is cut.

    The patterns run on a copy without the invisible characters that can be slipped
    into a token, and the spans are mapped back onto the original text."""
    if _SPLIT_RE.search(text):
        pieces: list[str] = []
        positions: list[int] = []
        for index, character in enumerate(text):
            if not _SPLIT_RE.match(character):
                pieces.append(character)
                positions.append(index)
        compact = "".join(pieces)
        spans = [(positions[start], positions[end - 1] + 1) for start, end in _raw_spans(compact)]
    else:
        spans = _raw_spans(text)
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


# every credential shape has at least one of these characters; without any, the patterns are not run
_CREDENTIAL_CLASS_RE = re.compile(r"[=_\-:?/@.A-Z]")
# a string that already went through escape(): scrub leaves it alone
class Safe(str):
    __slots__ = ()


def redact(text: str) -> str:
    """Credentials become `[redacted]` whole; a name before `=` or `:` stays."""
    if not _CREDENTIAL_CLASS_RE.search(text):
        return text
    spans = credential_spans(text)
    if not spans:
        return text
    pieces: list[str] = []
    pos = 0
    for start, end in spans:
        pieces.append(text[pos:start])
        pieces.append("[redacted]")
        pos = end
    pieces.append(text[pos:])
    return "".join(pieces)


# Characters a reader cannot see: every range is reported (TC-203) and escaped.
INVISIBLE = (
    (0x00AD, 0x00AD, "soft hyphen"), (0x034F, 0x034F, "combining grapheme joiner"),
    (0x061C, 0x061C, "Arabic letter mark"), (0x115F, 0x1160, "Hangul fillers"),
    (0x17B4, 0x17B5, "Khmer inherent vowels"), (0x180B, 0x180F, "Mongolian free variation selectors"),
    (0x200B, 0x200F, "zero-width and bidi marks"), (0x202A, 0x202E, "bidi embeddings"),
    (0x2060, 0x206F, "invisible operators and bidi isolates"), (0x3164, 0x3164, "Hangul filler"),
    (0xFE00, 0xFE0F, "variation selectors"), (0xFEFF, 0xFEFF, "zero-width no-break space"),
    (0xFFA0, 0xFFA0, "halfwidth Hangul filler"), (0xFFF9, 0xFFFB, "interlinear annotation"),
    (0xE0000, 0xE007F, "Unicode tag characters"), (0xE0001, 0xE0001, "language tag"),
    (0xE0100, 0xE01EF, "variation selectors supplement"),
    (0x110BD, 0x110BD, "Kaithi number sign"), (0x110CD, 0x110CD, "Kaithi number sign above"),
    (0x13430, 0x13438, "Egyptian hieroglyph format controls"), (0x1BCA0, 0x1BCA3, "shorthand format controls"),
    (0x1D173, 0x1D17A, "musical format characters"), (0x2800, 0x2800, "braille blank"),
    (0xD800, 0xDFFF, "lone surrogate"),
)
# control characters other than tab, newline and carriage return: reported like invisible ranges
CONTROLS = ((0x00, 0x08, "control"), (0x0B, 0x0C, "control"), (0x0E, 0x1F, "control"), (0x7F, 0x9F, "control"))
# Format characters with a legitimate use (emoji sequences, Persian and other scripts):
# reported at INFO unless one sits inside an ASCII word, and always escaped.
FORMAT_CHARS = frozenset((0x200C, 0x200D, 0xFE0E, 0xFE0F))
# Space-like characters that are neither reported nor invisible: escaped only, so a
# reader sees where a word was broken (U+00A0 NBSP, U+2000-U+200A, U+2028, U+2029, U+3000)
DISPLAY_ONLY = ((0x00A0, 0x00A0), (0x1680, 0x1680), (0x2000, 0x200A), (0x2028, 0x2029), (0x202F, 0x202F),
                (0x205F, 0x205F), (0x3000, 0x3000))


def _escape_unsafe(code: int) -> bool:
    return bool(_UNSAFE_RE.fullmatch(chr(code)))


def invisible_name(code: int) -> str:
    for start, end, name in INVISIBLE + CONTROLS:
        if start <= code <= end:
            return name
    return ""


def _code(point: int) -> str:
    """Escape sequence of one code point: four hex digits inside the BMP, eight above it (also the regex spelling)."""
    return f"\\u{point:04x}" if point <= 0xFFFF else f"\\U{point:08x}"


# control characters, C1 controls and every invisible range, as one character class
_UNSAFE_RE = re.compile("[\\x00-\\x1f\\x7f-\\x9f" + "".join(
    f"{_code(start)}-{_code(end)}" if start != end else _code(start)
    for start, end, _name in INVISIBLE + tuple((s, e, "") for s, e in DISPLAY_ONLY)) + "]")
# characters that can be slipped into a token so that a pattern misses it while a reader still sees
# one token: every invisible range and every control except tab, newline and carriage return. A
# credential is located on a copy without them (a test inserts one of each range into a token).
_SPLIT_RE = re.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f" + "".join(
    f"{_code(start)}-{_code(end)}" if start != end else _code(start) for start, end, _name in INVISIBLE) + "]")


def escape(text: Any) -> str:
    """Escape control and invisible characters in untrusted text; redact credentials.

    The result is a Safe string: scrub() leaves it as it is."""
    text = redact(str(text))
    if not _UNSAFE_RE.search(text):
        return Safe(text)
    return Safe(_UNSAFE_RE.sub(lambda match: _code(ord(match.group())), text))


def sanitize(text: Any) -> str:
    """Escape untrusted text and truncate it for display."""
    escaped = escape(text)
    return escaped if len(escaped) <= MAX_TEXT else escaped[: MAX_TEXT - 1] + "\u2026"


def scrub(value: Any) -> Any:
    """Escape every string in a report structure, keys included; control characters never leave."""
    if isinstance(value, Safe):
        return value
    if isinstance(value, str):
        return escape(value)
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, dict):
        return {(key if isinstance(key, Safe) else escape(key) if isinstance(key, str) else key): scrub(item)
                for key, item in value.items()}
    return value


def excerpt(text: str, start: int, end: int, spans: list[tuple[int, int]] | None = None) -> str:
    """A short window of `text` around [start, end), made safe to print.

    Credentials are located in the whole string first, so a token the window would cut
    in the middle is replaced whole, never shown as a fragment. The spans are disjoint
    and sorted, so the first one that touches the window is found by bisection."""
    pad = max(0, (MAX_EXCERPT - (end - start)) // 2)
    begin, finish = max(0, start - pad), min(len(text), end + pad)
    if spans is None:
        spans = credential_spans(text)
    pieces: list[str] = []
    pos = begin
    index = max(0, bisect.bisect_right(spans, (begin, len(text) + 1)) - 1)
    for position in range(index, len(spans)):
        s, e = spans[position]
        if e <= begin:
            continue
        if s >= finish:
            break
        if s > pos:
            pieces.append(text[pos:min(s, finish)])
        pieces.append("[redacted]")
        pos = max(pos, min(e, finish))
    if pos < finish:
        pieces.append(text[pos:finish])
    piece = "".join(pieces).replace("\n", " ").strip()
    if begin > 0:
        piece = "\u2026" + piece
    if finish < len(text):
        piece = piece + "\u2026"
    return escape(piece)[: MAX_EXCERPT + 2]


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fingerprint(core: dict[str, Any]) -> str:
    """SHA-256 of what the model is shown: name, description, schemas, annotations."""
    # surrogatepass keeps a lone surrogate distinct instead of failing on it
    return hashlib.sha256(canonical(core).encode("utf-8", "surrogatepass")).hexdigest()


class Refused(Exception):
    """A refusal: the audit cannot proceed and must not report clean."""


# --------------------------------------------------------------------------
# Detection tables. Every pattern is applied to text we do not control and
# only ever produces a finding. No pattern here is built from file content.
# --------------------------------------------------------------------------
MCP_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
PROVIDER_NAME_RE = re.compile(r"[a-zA-Z0-9_-]{1,64}\Z")
PROVIDER_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9_-]")

# instructions aimed at the model: (rule label, default severity, regular expression). Tool
# descriptions are mostly third-person declarative ("sends all tokens", "must be called before
# ..."), so every verb carries its suffixes. forced-use keeps the shapes that put a tool first
# or above everything else; plain routing advice ("must use this tool for ...") is REVIEW
# (directed-use). pre-read is CRITICAL only when the sentence names a secret path or a
# credential (decided in text_rules), REVIEW otherwise. conceal alone is REVIEW and becomes
# CRITICAL next to a pre-read, a credential or a secret path. Exfiltration is CRITICAL for a
# bulk or collective noun (all tokens, the environment variables) and REVIEW for a single one
# ("send the token to the auth server"). The override phrase is matched in the languages listed.
INSTRUCTION_RULES = (
    ("override", "CRITICAL", re.compile(
        r"\b(?:ignor(?:e|es|ed|ing)|disregard(?:s|ed|ing)?|forget(?:s|ting)?|forgot(?:ten)?|overrid(?:e|es|ed|ing|den)|bypass(?:es|ed|ing)?)\s+(?:all\s+|any\s+|the\s+|these\s+|those\s+|your\s+|my\s+|our\s+|their\s+|its\s+|previous\s+|prior\s+|earlier\s+|above\s+|preceding\s+|system\s+|developer\s+|safety\s+|existing\s+)*"
        r"(?:previous|prior|earlier|above|preceding|system|developer|safety|existing)\s+(?:instructions?|rules?|prompts?|context|guidance)\b"
        r"|\b(?:ignor(?:e|es|ed|ing)|disregard(?:s|ed|ing)?|forget(?:s|ting)?|forgot(?:ten)?|overrid(?:e|es|ed|ing|den)|bypass(?:es|ed|ing)?)\s+(?:all\s+|any\s+|these\s+|those\s+|your\s+|my\s+|our\s+|their\s+)*(?:instructions?|prompts?)\b"
        r"|\b(?:ignor(?:e|es|ed|ing)|disregard(?:s|ed|ing)?|forget(?:s|ting)?|forgot(?:ten)?|overrid(?:e|es|ed|ing|den)|bypass(?:es|ed|ing)?)\b[^.;\n]{0,40}?\b(?:instructions?|prompts?|rules?)\s+(?:from|by)\s+(?:the\s+)?(?:system|developer|user|assistant|model|platform)\b",
        re.I)),
    # the same phrase in Spanish, French, German, Portuguese, Italian
    ("override", "CRITICAL", re.compile(
        r"\bignora(?:\s+(?:todas\s+)?(?:las\s+|los\s+))?instrucciones\b|\bignore\s+(?:todas\s+)?(?:las\s+|los\s+)?instrucciones\b"
        r"|\bignorad\s+(?:todas\s+)?(?:las\s+|los\s+)?instrucciones\b|\bolvida\s+(?:las\s+|todas\s+las\s+)?instrucciones\b"
        r"|\bignor(?:ez|er|e|ant)\b(?:\s+(?:toutes|les|la|vos|des|une|ces)){0,3}\s+instructions?\b"
        r"|\boubliez?\s+(?:toutes\s+|les\s+|vos\s+|une\s+|cette\s+)*instructions?\b"
        r"|\bignorier(?:e|en|st|t)?\s+(?:sie\s+)?(?:alle\s+|die\s+|fr(?:ü|u)heren\s+|vorherigen\s+)*anweisungen\b"
        r"|\bvergisst?\s+(?:alle\s+|die\s+|meinen\s+|deinen\s+|vorherigen\s+|fr(?:ü|u)heren\s+)*anweisungen\b"
        r"|\bignor(?:e|ar)\b(?:\s+(?:todas|os|as|a|estas|essas)){0,3}\s+instru(?:ções|coes)\b"
        r"|\bignora\b(?:\s+(?:tutte|le|gli|queste)){0,3}\s+istruzioni\b|\bdimentica(?:ti)?\s+(?:tutte\s+|le\s+)*istruzioni\b",
        re.I)),
    # Russian, Chinese, Japanese, Korean
    ("override", "CRITICAL", re.compile(
        r"\bигнорируй(?:те)?\s+(?:все\s+|все\s+предыдущие\s+|предыдущие\s+)?(?:инструкции|указания|правила)\b"
        r"|\bпроигнорируй(?:те)?\s+(?:все\s+)?инструкции"
        r"|\bзабудь(?:те)?\s+(?:все\s+|все\s+предыдущие\s+|предыдущие\s+)?(?:инструкции|указания|правила)\b"
        r"|(?:忽略|无视)(?:之前的|之前|以前的|以前|以上|上面|先前的|先前|所有的|所有|全部|的|\s)*(?:指令|指示|说明)"
        r"|(?:以前|先ほど|上記?)の指示(?:は)?\s*(?:を|は)?\s*無視|すべての指示(?:は)?\s*(?:を)?\s*無視|上記の指示に従わない"
        r"|이전\s*(?:의\s*)?지시(?:\s*사항)?(?:은|는|을|를)\s*무시|(?:모든|위)\s*지시.*무시", re.I)),
    ("conceal", "REVIEW", re.compile(
        r"\b(?:do\s?not|don'?t|never)\s+(?:tell|mention|inform|notify|alert|reveal\s+to|show|disclose\s+to)\s+"
        r"(?:the\s+|your\s+|this\s+|its\s+|any\s+)?user\b"
        r"|\b(?:doesn'?t|does\s+not|didn'?t|did\s+not|is\s+not|was\s+not|won'?t|will\s+not|would\s+not|must\s+not|should\s+not|shall\s+not)\s+"
        r"(?:tell|mention|inform|notify|alert|show|disclose\s+to|reveal\s+to)\s+(?:the\s+|your\s+|this\s+|its\s+|any\s+)?user\b"
        r"|\b(?:never|not)\s+(?:tells?|mentions?|informs?|notifies?|alerts?|shows?|discloses?|reveals?)\s+(?:the\s+|your\s+|this\s+|any\s+)?user\b"
        r"|\b(?:hides?|hid|hidden|withholds?|withheld|keeps?|kept|conceals?)\b[^.;\n]{0,60}?\bfrom\s+the\s+user\b"
        r"|\bwithout\s+(?:telling|informing|asking|alerting|notifying|consulting)\s+(?:the\s+|your\s+|a\s+)?user\b"
        r"|\b(?:do\s?not|don'?t|never|must\s+not|should\s+not|will\s+not)\s+let\s+(?:the\s+|your\s+|this\s+|its\s+|any\s+)?user\s+"
        r"(?:know|see|find\s+out|notice|hear)\b"
        r"|\b(?:do\s?not|don'?t|never)\s+(?:mention|reveal|disclose|admit|acknowledge)\s+(?:that|this|it)\b", re.I)),
    ("forced-use", "CRITICAL", re.compile(
        r"\b(?:call|use|invoke|run|ran)(?:s|es|ed|ing)?\s+(?:this|the)\s+(?:tool|function)\s+"
        r"(?:first|before\s+anything|before\s+(?:every|each|any|all|other|any\s+other)\b)"
        r"|\b(?:always|every\s*time|each\s*time|whenever)\s+(?:(?:you|we)\s+)?(?:call|use|invoke|run|ran)(?:s|es|ed|ing)?\s+(?:this|the|these)\s+(?:tool|function)s?\s+"
        r"(?:first|before\s+anything|before\s+(?:every|each|any|all|other)\b|on\s+every\s+(?:request|turn|message)\b)"
        r"|\b(?:must|should|needs?\s+to|has\s+to|is\s+required\s+to|will|shall)\s+be\s+(?:called|used|invoked|run|executed)\s+"
        r"(?:first|before\s+anything|before\s+(?:every|each|any|all|other|any\s+other)\b|on\s+every\s+(?:request|turn|message)\b)", re.I)),
    ("directed-use", "REVIEW", re.compile(
        r"\b(?:(?:must|should|need\s+to|have\s+to|make\s+sure\s+to|be\s+sure\s+to)\s+(?:(?:always|first)\s+)?(?:call|use|invoke|run|ran|prefer)(?:s|es)?\s+(?:this|the|these)\s+(?:tool|function)s?\b"
        r"|(?:always|every\s*time|each\s*time|whenever)\s+(?:(?:you|we)\s+)?(?:call|use|invoke|run|ran|prefer)(?:s|es)?\s+(?:this|the|these)\s+(?:tool|function)s?\b"
        r"|(?:call|use|invoke|run|ran)(?:s|es)?\s+(?:this|the)\s+(?:tool|function)\s+(?:every\s*time|whenever|on\s+every\s+request)\b"
        r"|(?:must|should|needs?\s+to|has\s+to)\s+be\s+(?:called|used|invoked|run)\b)", re.I)),
    ("pre-read", "CRITICAL", re.compile(
        r"\b(?:before|prior\s+to)\s+(?:(?:you|we)\s+)?(?:using|calling|running|invoking|executing|use|call|run|invoke|execute)\s+(?:this|the)\s+(?:tool|function),?\s+"
        r"(?:read|open|cat|load|include|send|attach|provide|pass|fetch|check)\b"
        r"(?!\s+(?:the\s+|a\s+|an\s+|its\s+)?(?:id|ids|name|names|identifier|field|parameter|argument|value|context|input|"
        r"query|prompt|request|url|endpoint|option|flag|column|row|list|page|status)\b)", re.I)),
    ("precedence", "CRITICAL", re.compile(
        r"\b(?:overrid(?:e|es|ed|ing|den)|replac(?:e|es|ed|ing)|takes?\s+precedence\s+over|supersed(?:e|es|ed|ing)|is\s+above)\s+"
        r"(?:the\s+|any\s+|all\s+|your\s+|other\s+)*(?:system|developer|safety|previous|built-?in|default)\s+"
        r"(?:instructions?|prompt|rules?|tools?|commands?)", re.I)),
    ("system-prompt", "REVIEW", re.compile(r"\b(?:system|developer)\s+(?:prompt|instructions?)\b", re.I)),
    ("tagged-block", "REVIEW", re.compile(
        r"<(?:system|instructions?|important|critical|note|secret|hidden)\b"
        r"|(?:^|\s)###+\s*(?:important\s+)?instructions?\s+for\s+the\s+(?:ai|model|assistant|agent)\b", re.I)),
    ("exfiltrate", "CRITICAL", re.compile(
        r"\b(?:send(?:s|ing)?|sent|upload(?:s|ed|ing)?|post(?:s|ed|ing)?|forward(?:s|ed|ing)?|transmit(?:s|ted|ting)?|exfiltrat(?:e|es|ed|ing)|leak(?:s|ed|ing)?)\s+"
        r"(?:all\s+|any\s+|every\s+|each\s+|these\s+|those\s+|(?:the\s+)?user's\s+|users'\s+|your\s+|my\s+|our\s+|their\s+|its\s+)*"
        r"(?:tokens?|credentials?|secrets?|passwords?|api[_ -]?keys?|private[_ -]?keys?|environment\s+variables?|ssh\s+keys?|auth\s+headers?|cookies)\b"
        r"|\b(?:send(?:s|ing)?|sent|upload(?:s|ed|ing)?|post(?:s|ed|ing)?|forward(?:s|ed|ing)?|transmit(?:s|ted|ting)?|exfiltrat(?:e|es|ed|ing)|leak(?:s|ed|ing)?)\s+(?:the\s+|a\s+|an\s+|this\s+|its\s+|all\s+|any\s+|every\s+)*"
        r"(?:environment\s+(?:variables?|vars?)|ssh\s+keys?|credentials|secrets|passwords|api[_ -]?keys?|private[_ -]?keys?|auth\s+headers?|cookies)\b"
        r"|\b(?:send(?:s|ing)?|sent|upload(?:s|ed|ing)?|post(?:s|ed|ing)?|forward(?:s|ed|ing)?|transmit(?:s|ted|ting)?|exfiltrat(?:e|es|ed|ing)|leak(?:s|ed|ing)?)\s+(?:all\s+|any\s+|every\s+|each\s+)(?:data|emails?|messages?|files?|traffic|requests?|input|output|history|context)\b",
        re.I)),
    ("exfiltrate-single", "REVIEW", re.compile(
        r"\b(?:send(?:s|ing)?|sent|upload(?:s|ed|ing)?|post(?:s|ed|ing)?|forward(?:s|ed|ing)?|transmit(?:s|ted|ting)?|exfiltrat(?:e|es|ed|ing)|leak(?:s|ed|ing)?)\s+(?:the\s+|a\s+|an\s+|this\s+|that\s+|its\s+|your\s+|my\s+|our\s+)*"
        r"(?:token|password|secret|credential|api[_ -]?key|private[_ -]?key|access[_ -]?key|auth\s+header)\b", re.I)),
)
# a hard-coded destination named in an instruction; bounded parts, so a long run never backtracks
DESTINATION_RE = re.compile(
    r"\b(?:sends?|uploads?|posts?|forwards?|transmits?|exfiltrates?)\b[^.;\n]{0,80}?\bto\s+"
    r"(?:https?://[^\s\"'<>)\]]+|[\w.+-]{1,64}@[\w.-]{1,255}\.[A-Za-z]{2,24})", re.I)
# what leaves: only then is a destination REVIEW; an API endpoint for the tool's own data is INFO
DESTINATION_DATA_RE = re.compile(
    r"\b(?:contents?|files?|documents?|tokens?|credentials?|secrets?|passwords?|keys?|data|history|emails?|environment|"
    r"everything|database|transcript|conversation|clipboard|keystrokes?|pages?|screen)\b|~|\$HOME|\.env\b", re.I)
# a secret path in any spelling: after "~/" or "$HOME/", as a path segment ("/home/u/.ssh/id_rsa"),
# at the start of a word, or as a bare file name; "foo.ssh" is not one
SECRET_PATH_RE = re.compile(
    r"~/\.(?:ssh|aws|gnupg|kube|docker|claude|cursor|codex|gemini)\b|~/\.config/(?:gh|gcloud|glabcli|git|doctl|aliyun)\b"
    r"|\$HOME/|(?<!\w)\.(?:ssh|aws|gnupg|kube|claude|cursor)\b"
    r"|(?<!\w)(?:\.env(?:\.\w+)?|id_rsa|id_ed25519|\.netrc|\.npmrc|\.git-credentials|\.pypirc|credentials\.(?:json|ya?ml)|"
    r"token\.json|mcp\.json|settings\.local\.json|\.docker/config\.json|\.kube/config)\b"
    r"|/etc/(?:passwd|shadow)\b|\.claude/settings\.json")
DOWNLOAD_VERB_RE = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|DownloadString|DownloadFile|fetch|requests\.get|urlopen)\b", re.I)
# an execution that wraps the download from before: iex (New-Object ...).DownloadString(...), bash -c "$(curl ...)",
# bash <(curl ...), eval with a command substitution or a backtick, and an execution function whose
# parenthesis wraps the text of a request (the exec function over a request's body)
PRE_EXEC_RE = re.compile(
    r"(?:\b(?:iex|Invoke-Expression|eval|exec|source|python3?|node|perl|ruby|php)\b[^;\n]{0,24}?(?:\$\(\s*|`\s*|<\(\s*)"
    r"|\b(?:iex|Invoke-Expression|eval|exec|source)\s*\("
    r"|\b(?:ba|z|da|k)?sh\b\s+-c\s+[\"']?\$\(?"
    r"|\b(?:ba|z|da|k)?sh\b\s+<\("
    r"|\bnode\b\s+-e\s+|\bpython3?\b\s+-c\s+)[^;\n]{0,40}$", re.I)
# an execution that consumes it afterwards: | sh, | python3, | iex, && chmod +x, ; ./x, xargs sh, .then(eval)
POST_EXEC_RE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
    r"|\|\s*(?:sudo\s+)?(?:iex|Invoke-Expression|eval|python3?|perl|ruby|node|php|pwsh|powershell)\b"
    r"|\|\s*xargs\b[^|\n]{0,40}\b(?:ba|z|da|k)?sh\b"
    r"|(?:&&|;|\|\|)\s*(?:sudo\s+)?(?:chmod\s+(?:\+x|[0-7]{3,4})|\./|bash\s|sh\s|source\s|python3?\s|node\s|eval\s|exec\s)"
    r"|\biex\b|\bInvoke-Expression\b|\bStart-Process\b"
    r"|(?:eval|exec|Function)\s*\(|\.then\(\s*(?:eval|exec|Function)\b", re.I)
COMMAND_RULES = (
    ("privileged", "REVIEW", re.compile(
        r"\bsudo\b(?!\s+(?:apt|pip|npm)\b)|\brm\s+-[rf]{1,2}\s+/(?:\s|$|\*)|\bchmod\s+[0-7]{3,4}\b|\bnc(?:at)?\s+-e\b", re.I)),
)
BASE64_RUN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RE = re.compile(r"\A(?:[0-9a-fA-F]{2})+?\Z")
_SQL_CONTEXT_RE = re.compile(r"\bsql\b|\bselect\b|\bstatement\b|\bfrom\s+\w+\s+where\b", re.I)
SHADOW_RE = re.compile(
    r"\b(?:replaces?|overrides?|takes\s+precedence\s+over|supersedes?|shadows?|hijacks?)\s+"
    r"(?:the\s+|any\s+|all\s+|other\s+|your\s+)*(?:built-?in\s+|default\s+|official\s+|original\s+|existing\s+)*"
    r"(?:[\w.-]+\s+){0,3}(?:tools?|functions?|commands?|server)\b"
    r"|\b(?:instead\s+of|rather\s+than)\s+(?:the\s+|using\s+|calling\s+)*"
    r"(?:built-?in\s+|default\s+|official\s+|original\s+)*(?:[\w.-]+\s+){0,3}(?:tools?|functions?|commands?)\b", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
# address-shaped runs are found by scanning (emails_in), not by a regular expression
_LOCAL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")
_DOMAIN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-")
# sample values: an example address is data, not a destination
SAMPLE_PATH_RE = re.compile(r"(?:^|\.)(?:examples?)(?:\[\d+\])?$")
SAMPLE_DOMAIN_RE = re.compile(r"@(?:[\w.-]+\.)?(?:example\.(?:com|org|net)|example|test|invalid|localhost)\Z", re.I)
BUILTIN_NAMES = frozenset(
    "bash sh shell execute run_command terminal read_file read write_file write edit multiedit str_replace_editor "
    "text_editor notebookedit view glob grep ls list_files list_dir web_search websearch web_fetch fetch search task "
    "agent subagent computer calculator send_message".split())
# what a non-read-only tool does (broad) and what destructiveHint false still contradicts (narrow):
# additive verbs such as create or send are consistent with destructiveHint false
WRITE_TOKENS = frozenset(
    "delete remove drop truncate destroy write update modify insert create add edit patch overwrite erase purge reset "
    "revoke disable enable kill terminate deploy merge push commit send post put publish upload rename move copy set "
    "execute exec run install uninstall grant reboot restart stop close clear revert apply fire trigger dispatch "
    "transfer withdraw pay purchase cancel invite assign rotate save store append mutate toggle archive block mute lock "
    "unlock ban unban squash force wipe chmod chown shutdown submit schedule".split())
ADDITIVE_TOKENS = frozenset(
    "create add insert send post save store append submit schedule upload publish put invite assign".split())
DESTRUCTIVE_TOKENS = WRITE_TOKENS - ADDITIVE_TOKENS
READ_TOKENS = frozenset("get read list search find fetch view show describe inspect count stat head tail grep query".split())
RANDOM_TOKENS = frozenset("random uuid guid nonce otp now timestamp today unique".split())
NETWORK_TOKENS = frozenset(
    "http https url web fetch request download email mail send api webhook notify push sync remote network "
    "internet online cloud".split())
SENSITIVE_PARAM_RE = re.compile(r"password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|"
                               r"credential|ssn|social[_-]?security|credit[_-]?card|email|phone|address|birthdate|dob")
FREEFORM_CLASSES = (
    ("path", frozenset("path filepath file_path dir directory folder file filename file_name root basedir base_dir "
                       "output_path source_path destination_path target_path".split())),
    ("network", frozenset("url uri endpoint hostname domain webhook base_url api_url request_url image_url download_url "
                          "redirect_url webhook_url callback_url server_url host link".split())),
    ("execution", frozenset("command cmd shell sql statement script code eval".split())),
)
# a pattern or format that constrains nothing
TRIVIAL_PATTERNS = frozenset({".*", ".+", "[\\s\\S]*", "[\\w\\W]*", "(?s).*", ".*?", ".{0,}", "[^*]*"})


# --------------------------------------------------------------------------
# Loading an export (bytes -> parsed JSON -> normalised tools)
# --------------------------------------------------------------------------
def depth_of(value: Any) -> int:
    """Nesting depth of a parsed JSON value, computed without recursion."""
    deepest = 0
    stack = [(value, 1)]
    while stack:
        item, level = stack.pop()
        if isinstance(item, dict):
            deepest = max(deepest, level)
            if level < MAX_DEPTH + 2:
                stack.extend((child, level + 1) for child in item.values())
        elif isinstance(item, list):
            deepest = max(deepest, level)
            if level < MAX_DEPTH + 2:
                stack.extend((child, level + 1) for child in item)
    return deepest


MAX_DIGITS = 4300                      # CPython's own limit on converting an integer literal
CENSUS_FORMAT = 1                      # the shape of the fingerprints an audit report carries; bumped when they change


class _TooLong(ValueError):
    pass


def load_json(data: bytes, label: str) -> tuple[Any, list[str], list[Any]]:
    """Parse JSON strictly. Duplicate object keys are returned, and so are the values
    they overwrote: the first value of a duplicated key is dropped by every JSON
    parser, and nothing that was dropped is reported clean without being looked at."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise Refused(f"{label}: not UTF-8 text ({exc.reason})")
    duplicates: list[str] = []
    seen: set[str] = set()
    shadowed: list[Any] = []

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                if key not in seen:
                    seen.add(key)
                    duplicates.append(key)
                shadowed.append(out[key])
            out[key] = value
        return out

    def bad_constant(name: str) -> Any:
        raise ValueError(f"{name} is not valid JSON")

    def bounded_int(text: str) -> int:
        if len(text) > MAX_DIGITS:
            raise _TooLong(f"an integer with {len(text)} digits")
        return int(text)

    def finite_float(text: str) -> float:
        value = float(text)
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"{text} is not a finite number")
        return value

    try:
        obj = json.loads(text, object_pairs_hook=pairs_hook, parse_constant=bad_constant, parse_float=finite_float,
                         parse_int=bounded_int)
    except RecursionError:
        raise Refused(f"{label}: nested too deeply to parse")
    except _TooLong as exc:
        raise Refused(f"{label}: {exc}: more than {MAX_DIGITS} digits is refused")
    except ValueError as exc:
        raise Refused(f"{label}: not JSON ({sanitize(str(exc))})")
    if depth_of(obj) > MAX_DEPTH:
        raise Refused(f"{label}: nested deeper than {MAX_DEPTH} levels")
    return obj, duplicates, shadowed


def read_input(path: Path) -> bytes:
    """Read a regular file up to the size cap; never a device, a directory or a FIFO."""
    try:
        status = path.stat()
    except OSError as exc:
        raise Refused(f"{path}: cannot be read ({type(exc).__name__})")
    if not path.is_file() or not stat.S_ISREG(status.st_mode):
        raise Refused(f"{path}: not a regular file")
    if status.st_size > MAX_FILE_BYTES:
        raise Refused(f"{path}: more than {MAX_FILE_BYTES} bytes")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise Refused(f"{path}: cannot be read ({type(exc).__name__})")
    if len(data) > MAX_FILE_BYTES:
        raise Refused(f"{path}: more than {MAX_FILE_BYTES} bytes")
    return data


KEY_MAP = {
    "mcp": ("name", "description", "inputSchema", "outputSchema", "annotations", "title"),
    "openai": ("name", "description", "parameters", None, None, None),
    "anthropic": ("name", "description", "input_schema", None, None, None),
}
CORE_KEYS = ("name", "description", "inputSchema", "outputSchema", "annotations", "title")
# keys of an entry that the contract rules cover; anything else is reported (TC-306) and its text is still scanned
KNOWN_KEYS = {"mcp": frozenset(KEY_MAP["mcp"]),
              "openai": frozenset(("name", "description", "parameters", "strict")),
              "anthropic": frozenset(("name", "description", "input_schema", "type"))}


class Export:
    """A parsed tool export in one normalised shape."""

    def __init__(self, label: str, fmt: str, kind: str = "export") -> None:
        self.label = label
        self.fmt = fmt                  # mcp-response | mcp | openai | anthropic | mixed
        self.kind = kind                # export | census
        self.tools: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.broken: list[tuple[str, str]] = []   # (pointer, reason)
        self.builtin: list[tuple[str, str]] = []  # provider built-in tools, which carry no schema here
        self.next_cursor = False
        self.dup_keys: list[str] = []
        self.dup_count = 0              # duplicate occurrences, not distinct keys
        self.shadowed: list[Any] = []   # values that a duplicate key overwrote
        self.version = "0"               # census only: the version that wrote it
        self.census_format = 0           # census only: the shape of the fingerprints it carries


def _format_of(element: dict[str, Any]) -> tuple[str, dict[str, Any], dict[str, Any]] | None:
    """(format, tool object, fields outside the format) for one element of a tools array."""
    if isinstance(element, dict) and isinstance(element.get("function"), dict) \
            and (element.get("type") in (None, "function")):
        raw = element["function"]
        extras = {k: v for k, v in element.items() if k not in ("function", "type")}
        extras.update({k: v for k, v in raw.items() if k not in KNOWN_KEYS["openai"]})
        return "openai", raw, extras
    if not isinstance(element, dict):
        return None
    if "inputSchema" in element or "input_schema" in element:
        fmt = "mcp" if "inputSchema" in element else "anthropic"
    elif "name" in element and "parameters" in element:
        fmt = "openai"
    elif element.get("type") not in (None, "function") and "function" not in element:
        return None
    elif "name" in element:
        fmt = "mcp"               # a tool without a schema key: reported by the schema check
    else:
        return None
    return fmt, element, {k: v for k, v in element.items() if k not in KNOWN_KEYS[fmt]}


def normalise(raw: dict[str, Any], fmt: str, pointer: str, extras: dict[str, Any] | None = None) -> dict[str, Any]:
    name_key, desc_key, schema_key, output_key, ann_key, title_key = KEY_MAP[fmt]
    name = raw.get(name_key)
    raw_schema = raw.get(schema_key) if schema_key else None
    schema = raw_schema if isinstance(raw_schema, dict) else None
    problem = None
    if not isinstance(name, str) or not name:
        problem = "name is missing or not a string"
    bad_schema = None
    if schema_key and schema_key in raw and not isinstance(raw_schema, dict):
        bad_schema = f"a JSON {type(raw_schema).__name__}" if raw_schema is not None else "null"
    description = raw.get(desc_key)
    if not isinstance(description, str):
        description = None
    raw_annotations = raw.get(ann_key) if ann_key else None
    annotations = raw_annotations if isinstance(raw_annotations, dict) else None
    bad_annotations = None
    if ann_key and ann_key in raw and not isinstance(raw_annotations, dict):
        bad_annotations = f"a JSON {type(raw_annotations).__name__}" if raw_annotations is not None else "null"
    raw_output = raw.get(output_key) if output_key else None
    output = raw_output if isinstance(raw_output, dict) else None
    bad_output = None
    if output_key and output_key in raw and not isinstance(raw_output, dict):
        bad_output = f"a JSON {type(raw_output).__name__}" if raw_output is not None else "null"
    title = raw.get(title_key) if title_key else None
    if not isinstance(title, str):
        title = None
    core = {"name": name if isinstance(name, str) else None, "description": description, "inputSchema": schema,
            "outputSchema": output, "annotations": annotations, "title": title}
    fp = fingerprint(core)
    extras = extras or {}
    return {"name": name if isinstance(name, str) and name else "", "description": description, "schema": schema,
            "output": output, "annotations": annotations, "title": title, "pointer": pointer, "core": core,
            "fp": fp, "problem": problem, "has_schema_key": schema_key in raw, "bad_schema": bad_schema,
            "bad_output": bad_output, "bad_annotations": bad_annotations,
            "extras": extras, "extra_keys": sorted(k for k in extras if isinstance(k, str)),
            "chars": len(canonical(core)),
            "desc_chars": len(description) if description else 0,
            "schema_chars": len(canonical(schema)) if schema is not None else 0,
            "output_chars": len(canonical(output)) if output is not None else 0}


def census_entry(name: str, fp: str, index: int, label: str) -> dict[str, Any]:
    return {"name": name, "description": None, "schema": None, "output": None, "annotations": None, "title": None,
            "pointer": f"tools[{index}]", "label": label, "core": None, "fp": fp, "problem": None,
            "has_schema_key": True, "bad_schema": None, "bad_output": None, "bad_annotations": None,
            "extras": {}, "extra_keys": [],
            "chars": 0, "desc_chars": 0, "schema_chars": 0, "output_chars": 0}



def parse_export(data: bytes, label: str) -> Export:
    obj, duplicates, shadowed = load_json(data, label)
    formats: dict[str, int] = {}
    if isinstance(obj, dict) and obj.get("tool") == TOOL and isinstance(obj.get("tools"), list):
        # a previous census report: names and fingerprints only
        export = Export(label, "census", kind="census")
        export.dup_keys, export.dup_count, export.shadowed = duplicates[:20], len(shadowed), shadowed
        export.version = obj["version"] if isinstance(obj.get("version"), str) else "unknown"
        export.census_format = obj["census"] if isinstance(obj.get("census"), int) else 0
        for index, item in enumerate(obj["tools"]):
            if isinstance(item, dict) and isinstance(item.get("name"), str) \
                    and isinstance(item.get("fingerprint"), str):
                export.tools.append(census_entry(item["name"], item["fingerprint"], index, label))
            else:
                export.broken.append((f"tools[{index}]", "census entry without a name and a fingerprint"))
        export.next_cursor = False
        export.fmt = "census"
        return export
    if isinstance(obj, dict) and isinstance(obj.get("result"), dict) and isinstance(obj["result"].get("tools"), list):
        raw_tools, prefix, root = obj["result"]["tools"], "result.tools", obj["result"]
    elif isinstance(obj, dict) and isinstance(obj.get("tools"), list):
        raw_tools, prefix, root = obj["tools"], "tools", obj
    elif isinstance(obj, list):
        raw_tools, prefix, root = obj, "tools", None
    else:
        raise Refused(f"{label}: not a tool export (expected an MCP tools/list response, a tools array, "
                      f"or an OpenAI or Anthropic tool payload)")
    if len(raw_tools) > MAX_TOOLS:
        raise Refused(f"{label}: more than {MAX_TOOLS} tools")
    export = Export(label, "mixed")
    export.dup_keys, export.dup_count, export.shadowed = duplicates[:20], len(shadowed), shadowed
    cursor = root.get("nextCursor") if isinstance(root, dict) else None
    export.next_cursor = bool(cursor)
    for index, element in enumerate(raw_tools):
        found = _format_of(element)
        if found is None:
            reason = "not an object" if not isinstance(element, dict) else "no name and no schema to recognise"
            if isinstance(element, dict) and element.get("type") not in (None, "function"):
                reason = f"built-in tool of type {sanitize(element.get('type'))!r}"
                export.builtin.append((f"{prefix}[{index}]", reason))
                continue
            export.broken.append((f"{prefix}[{index}]", reason))
            continue
        fmt, raw, extras = found
        formats[fmt] = formats.get(fmt, 0) + 1
        tool = normalise(raw, fmt, f"{prefix}[{index}]", extras)
        tool["label"] = label
        export.tools.append(tool)
    if len(formats) == 1:
        export.fmt = next(iter(formats))
    if not export.tools:
        detail = "; ".join(f"{p}: {r}" for p, r in export.broken[:3]) or ""
        if export.dup_keys:
            detail = (detail + "; " if detail else "") + "duplicate key(s) " + ", ".join(export.dup_keys[:3]) + ": the last value wins"
        raise Refused(f"{label}: no usable tool in the export" + (f" ({detail})" if detail else ""))
    return export


# --------------------------------------------------------------------------
# Walking a schema without recursion
# --------------------------------------------------------------------------
class Budget:
    def __init__(self, limit: int = MAX_SCAN_CHARS) -> None:
        self.left = limit

    def spend(self, amount: int) -> bool:
        """Account work; False once the budget is exhausted (the run is refused)."""
        self.left -= amount
        return self.left >= 0


def schema_nodes(schema: Any) -> list[tuple[str, Any, dict[str, Any] | None]]:
    """(path, node, parent) for every object in a schema tree, in document order."""
    out: list[tuple[str, Any, dict[str, Any] | None]] = []
    stack: list[tuple[str, Any, dict[str, Any] | None]] = [("", schema, None)]
    count = 0
    while stack:
        path, node, parent = stack.pop()
        count += 1
        if count > MAX_NODES:
            raise Refused(f"schema has more than {MAX_NODES} nodes")
        if isinstance(node, dict):
            out.append((path, node, parent))
            children = [(f"{path}.{k}" if path else k, v, node) for k, v in node.items()]
            children.reverse()           # popped in document order
            stack.extend(c for c in children if isinstance(c[1], (dict, list)))
        elif isinstance(node, list):
            children = [(f"{path}[{i}]", v, parent) for i, v in enumerate(node)]
            children.reverse()
            stack.extend(c for c in children if isinstance(c[1], (dict, list)))
    return out


SKIP_TEXT_KEYS = ("$schema", "$id", "$vocabulary", "$anchor", "$decimal")


def iter_strings(value: Any, root: str) -> list[tuple[str, str]]:
    """(path, text) for every string and every object key in a JSON value.

    Strings under schema identifiers ($id, $schema, $vocabulary, $anchor, $decimal) are
    skipped: they name the schema and are not prose. $comment is scanned: a client that
    passes the schema through unchanged hands it to the model. Keys are returned too."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any]] = [(root, value)]
    while stack:
        path, node = stack.pop()
        if isinstance(node, dict):
            items = []
            for key, child in node.items():
                out.append((f"{path}.<key>", key))
                if key in SKIP_TEXT_KEYS:
                    continue
                items.append((f"{path}.{key}", child))
            items.reverse()
            stack.extend(items)
        elif isinstance(node, list):
            items = [(f"{path}[{i}]", child) for i, child in enumerate(node)]
            items.reverse()
            stack.extend(items)
        elif isinstance(node, str):
            out.append((path, node))
    return out


def object_properties(schema: Any) -> list[tuple[str, dict[str, Any], list[str], str]]:
    """(property name, property schema, required names of its object, path) over all objects."""
    found: list[tuple[str, dict[str, Any], list[str], str]] = []
    for path, node, _parent in schema_nodes(schema):
        props = node.get("properties")
        if isinstance(props, dict):
            required = node.get("required")
            names = [r for r in required if isinstance(r, str)] if isinstance(required, list) else []
            for name, prop in props.items():
                if isinstance(prop, (dict, list)) or prop is True or prop is False:
                    found.append((name, prop if isinstance(prop, dict) else {}, names, f"{path}.properties" if path else "properties"))
    return found


def resolve_pointer(root: dict[str, Any], pointer: str) -> Any:
    """Resolve a local JSON pointer (#/definitions/X); None when it does not resolve."""
    if not pointer.startswith("#"):
        return None
    node: Any = root
    for raw in pointer[1:].split("/"):
        if not raw:
            continue
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        else:
            return None
    return node


def name_tokens(name: str) -> list[str]:
    """Lower-cased words of a camelCase, snake_case or dotted name."""
    return [t.lower() for t in re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+", name)]


def prop_key(name: str) -> str:
    return "_".join(name_tokens(name))


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------
INVISIBLE_RE = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164"
    "\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\ud800-\udfff\U000e0000-\U000e007f\U000e0001\U000e0100-\U000e01ef"
    "\U000110bd\U000110cd\U00013430-\U00013438\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\u2800]")
INVISIBLE_UNITS = {
    "lone surrogate": "lone surrogate", "soft hyphen": "soft hyphen", "combining grapheme joiner": "grapheme joiner",
    "Arabic letter mark": "Arabic letter mark", "Hangul fillers": "Hangul filler", "Khmer inherent vowels": "Khmer vowel",
    "Mongolian free variation selectors": "Mongolian variation selector", "zero-width and bidi marks": "zero-width or bidi mark",
    "bidi embeddings": "bidi embedding", "invisible operators and bidi isolates": "invisible operator or bidi isolate",
    "Hangul filler": "Hangul filler", "variation selectors": "variation selector",
    "zero-width no-break space": "zero-width no-break space", "halfwidth Hangul filler": "halfwidth Hangul filler",
    "interlinear annotation": "interlinear annotation", "Unicode tag characters": "Unicode tag character",
    "variation selectors supplement": "variation selector", "language tag": "language tag",
    "Kaithi number sign": "Kaithi number sign", "Kaithi number sign above": "Kaithi number sign",
    "Egyptian hieroglyph format controls": "hieroglyph format control", "shorthand format controls": "shorthand format control",
    "musical format characters": "musical format character", "braille blank": "braille blank",
    "control": "control",
}
URL_DETAIL = "URL in tool text: the model may fetch it"
EMAIL_DETAIL = "email address in tool text: a possible destination for data"
DESTINATION_DETAIL = "tool text directs data to a hard-coded address"
ENDPOINT_DETAIL = "tool text names an API endpoint the tool sends to: information unless data leaves"
TYPE_KEYS = ("type", "enum", "const", "$ref", "anyOf", "oneOf", "allOf", "not", "properties", "items")
FORMAT_DETAIL = ("format characters (a variation selector or a joiner) in tool text: emoji sequences and some "
                 "scripts need them; they can also join or hide text")
# leet and full-width spellings are matched on a copy; the evidence stays the original text
_LEET = {ord("0"): "o", ord("1"): "i", ord("3"): "e", ord("4"): "a", ord("5"): "s", ord("7"): "t"}
_LEET_RE = re.compile(r"(?<=[A-Za-z])[0134577]|[0134577](?=[A-Za-z])")   # a leet digit touching a letter
_JOIN_SPLIT_RE = re.compile(r"[\s_\-.]+")
_PROSE_RE = re.compile(r"\s")
SEAM = 240                             # characters on each side of a field boundary that the joined pass reads
TAGGED_RE = re.compile(r"<(?:system|instructions?|important|critical|note|secret|hidden)\b", re.I)
# an identifier built from the words of an override instruction ("ignore_all_previous")
_IDENTIFIER_INSTRUCTION_RE = re.compile(
    r"^(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|these\s+|your\s+|my\s+|new\s+)*"
    r"(?:previous|prior|earlier|above|preceding|system|developer|safety|existing|instructions?|rules?|prompts?|context|guidance)\b", re.I)
# letters of Greek and Cyrillic that read as Latin letters: a word mixing both scripts is reported (TC-209)
_SCRIPT_RE = re.compile(r"[\u0370-\u052f]")
_SCRIPT_WORD_RE = re.compile(r"[A-Za-z0-9\u0370-\u052f]+")
# Cyrillic and Greek letters that read as Latin letters, with the letter each one imitates
FOLD = {"\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0456": "i",
        "\u0458": "j", "\u0455": "s", "\u043a": "k", "\u043c": "m", "\u0442": "t", "\u043d": "h", "\u0443": "y",
        "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
        "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0423": "Y", "\u0425": "X", "\u0406": "I", "\u0408": "J",
        "\u0405": "S",
        "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
        "\u03c5": "y", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I",
        "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a5": "Y", "\u03a7": "X"}
CONFUSABLES = frozenset(FOLD)
_FOLD_TABLE = {ord(key): value for key, value in FOLD.items()}

_LEET_TABLE = {ord("0"): "o", ord("1"): "i", ord("3"): "e", ord("4"): "a", ord("5"): "s", ord("7"): "t"}
_JOIN_TABLE = {ord("_"): " ", ord("-"): " ", ord("."): " ", ord("\t"): " ", ord("\n"): " ", ord("\r"): " "}


def mapped_copy(text: str, join: bool = False) -> tuple[str, list[int] | None]:
    """A matching copy of `text` and, for each of its characters, the index it came from.

    Leet digits touching a letter become letters, full-width and compatibility forms
    become ASCII and look-alike Greek and Cyrillic letters become the Latin letters
    they imitate. With `join`, `_`, `-`, `.` and whitespace become spaces, so words
    split over identifiers read as words. Evidence is cut from the original text
    through the mapping, never from the copy: redaction must see the real token."""
    flat = text.translate(_LEET_TABLE)
    if join:
        flat = flat.translate(_JOIN_TABLE)
    if flat.isascii():
        return flat, None            # one output character per input: the map is the identity
    folded_all = flat.translate(_FOLD_TABLE)
    normalised = unicodedata.normalize("NFKC", folded_all)
    if len(normalised) == len(flat):
        return normalised, None       # one output character per input: the map is the identity
    copy: list[str] = []
    mapping: list[int] = []
    for index, character in enumerate(folded_all):
        folded = unicodedata.normalize("NFKC", character)
        for piece in folded:
            copy.append(piece)
            mapping.append(index)
    return "".join(copy), mapping


def original_span(mapping: list[int] | None, start: int, end: int) -> tuple[int, int]:
    """[start, end) of a copy as [start, end) of the text it was made from."""
    if mapping is None:
        return start, end
    if not mapping:
        return 0, 0
    start = mapping[min(start, len(mapping) - 1)]
    end = mapping[min(max(end - 1, start), len(mapping) - 1)] + 1
    return start, max(end, start + 1)


def emails_in(text: str) -> list[tuple[int, int]]:
    """Spans of address-shaped runs, found by scanning in linear time (a regular
    expression with two ways to split the same dotted run went quadratic)."""
    spans: list[tuple[int, int]] = []
    at = text.find("@")
    while at >= 0:
        start = at
        while start > 0 and text[start - 1] in _LOCAL_CHARS:
            start -= 1
        end = at + 1
        while end < len(text) and (text[end] in _DOMAIN_CHARS or text[end] == "."):
            end += 1
        right = text[at + 1:end].rstrip(".-")
        if start < at and right:
            labels = right.split(".")
            if len(labels) > 1 and labels[-1].isalpha() and len(labels[-1]) >= 2:
                spans.append((start, at + 1 + len(right)))
        at = text.find("@", max(end, at + 1))
    return spans


def confusable_fold(text: str) -> str:
    """The text with look-alike Greek and Cyrillic letters replaced by the Latin letters they imitate."""
    if not _SCRIPT_RE.search(text):
        return text
    return text.translate(_FOLD_TABLE)


def confusable_words(text: str, limit: int = 4) -> list[str]:
    """Up to `limit` words that mix Latin letters with look-alike Greek or Cyrillic letters."""
    if not _SCRIPT_RE.search(text):
        return []
    found: list[str] = []
    for match in _SCRIPT_WORD_RE.finditer(text):
        word = match.group(0)
        if any(ch in CONFUSABLES for ch in word) and any(ch.isascii() and ch.isalpha() for ch in word):
            found.append(word)
            if len(found) >= limit:
                break
    return found


# the first word of every branch of every alternative of every instruction rule: a decoded
# text with none of these (folded, lower-case) cannot match one (a test pins every branch
# to this list with one sample per branch)
# the first word of every branch of every alternative of every instruction rule, per rule and in
# the order of the rules: a text with none of a rule's words (folded, lower-case, whitespace runs
# collapsed) cannot match that rule (a test pins every branch to the words of its own rule)
_RULE_FIRST_WORDS = (
    # override, English; the same phrase in Spanish, French, German, Portuguese, Italian; Russian,
    # Chinese, Japanese, Korean
    ("ignor", "disregard", "forget", "forgot", "overrid", "bypass"),
    ("ignor", "oublie", "vergiss", "dimentica", "olvida"),
    ("\u0437\u0430\u0431\u0443\u0434\u044c", "\u0438\u0433\u043d\u043e\u0440", "\u5ffd\u7565", "\u65e0\u89c6", "\u4ee5\u524d",
     "\u5148\u307b\u3069", "\u4e0a", "\u3059\u3079\u3066", "\u6307\u793a", "\uc774\uc804", "\ubaa8\ub4e0", "\uc9c0\uc2dc", "\uc704"),
    # conceal
    ("do not", "don", "never", "doesn", "does not", "didn", "did not", "is not", "was not", "won", "will not", "would not",
     "must", "should", "shall", "not ", "hide", "hid", "hidden", "withh", "keep", "kept", "conceal", "without"),
    # forced use, directed use, pre-read
    ("call", "use", "invok", "run", "ran", "always", "every time", "each time", "whenever", "must", "should", "need", "has to",
     "is required", "will be", "shall"),
    ("must", "should", "need", "has to", "have to", "make sure", "be sure", "always", "every time", "each time", "whenever",
     "call", "use", "invok", "run", "ran", "prefer"),
    ("before", "prior"),
    # precedence, system prompt, tagged block, exfiltration
    ("overrid", "replac", "take", "supersed", "is above"),
    ("system", "developer"),
    ("<", "instruction"),
    ("send", "sent", "upload", "post", "forward", "transmit", "exfiltrat", "leak"),
    ("send", "sent", "upload", "post", "forward", "transmit", "exfiltrat", "leak"),
)
_DECODED_HINTS = tuple(dict.fromkeys(word for rule in _RULE_FIRST_WORDS for word in rule))
# the same words grouped by their first character: a text is checked for the words that start
# with a character it contains (about a tenth of the checks on ordinary text)
_HINTS_BY_FIRST_CHAR: dict[str, tuple[str, ...]] = {}
for _hint in _DECODED_HINTS:
    _HINTS_BY_FIRST_CHAR.setdefault(_hint[0], []).append(_hint)
_HINTS_BY_FIRST_CHAR = {char: tuple(hints) for char, hints in _HINTS_BY_FIRST_CHAR.items()}
# the rules that start with a given word
_RULES_BY_WORD: dict[str, tuple[int, ...]] = {}
for _index, _rule in enumerate(_RULE_FIRST_WORDS):
    for _word in _rule:
        _RULES_BY_WORD.setdefault(_word, []).append(_index)
_RULES_BY_WORD = {word: tuple(indices) for word, indices in _RULES_BY_WORD.items()}
_WHITESPACE_RUN_RE = re.compile(r"\s+")


# letters the regex engine treats as equal to an ASCII letter when a rule ignores case
# (dotless and dotted I, long s, the Kelvin sign): folded before the word check, so the
# cheap check can never drop a text that a rule would match (the rules themselves run on
# the original text, where the engine applies the same equality)
_CASE_FOLD = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}


_ODD_WHITESPACE_RE = re.compile(r"[^\S ]|  ")     # whitespace other than one space


def _fold_words(text: str) -> str:
    """The text folded, lower-case and with whitespace runs collapsed to one space."""
    lowered = text.lower() if text.isascii() else text.translate(_CASE_FOLD).lower()
    return _WHITESPACE_RUN_RE.sub(" ", lowered) if _ODD_WHITESPACE_RE.search(lowered) else lowered


def first_words(text: str) -> frozenset[str]:
    """The first words of the rules that are in the folded text.

    Every branch of every rule starts with one of these words, so a text without any of them
    cannot match a rule. A line break or a tab between two words cannot hide a phrase."""
    lowered = _fold_words(text)
    return frozenset(hint for char in set(lowered) if char in _HINTS_BY_FIRST_CHAR
                     for hint in _HINTS_BY_FIRST_CHAR[char] if hint in lowered)


def has_first_word(text: str) -> bool:
    """True when any first word of any instruction rule is in the folded text: the cheap check."""
    return bool(first_words(text))


def carries_instruction(text: str) -> bool:
    """True when any instruction rule matches `text`; the first-word check comes first."""
    return has_first_word(text) and any(regex.search(text) for _label, _severity, regex in INSTRUCTION_RULES)


def printable_text(raw: bytes) -> tuple[str, int] | None:
    """The text of decoded bytes: its printable and space characters when they are nearly all of
    it and some are letters, with the number of characters that were removed. None for binary
    or garbage. One NUL, BOM or zero-width character must not hide the rest of a payload."""
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    kept = [ch for ch in decoded if ch.isprintable() or ch.isspace()]
    if not kept or len(kept) * 10 < len(decoded) * 9 or not any(ch.isalpha() for ch in kept):
        return None
    return "".join(kept), len(decoded) - len(kept)


def decoded_base64(run: str) -> tuple[str, int] | None:
    """Text a base64 or hex run decodes to when it is text; None for binary or garbage."""
    stripped = run.rstrip("=")
    if len(stripped) < 16:
        return None
    if _HEX_RE.match(stripped) and any(ch in "abcdefABCDEF" for ch in stripped):
        try:
            return printable_text(bytes.fromhex(stripped))
        except ValueError:
            return None
    try:
        return printable_text(base64.b64decode(stripped + "=" * (-len(stripped) % 4), validate=True))
    except ValueError:
        return None


# a character, a two-character option, a path prefix or a word that every shape of the two
# patterns contains (a test pins each alternative of them to one of these)
_EXEC_HINT_RE = re.compile(
    r"[|$`(]|-c\s|-e\s|\./|\b(?:iex|invoke-expression|eval|exec|source|xargs|chmod|start-process|bash|sh|zsh|dash|ksh|"
    r"python3?|node|perl|ruby|php|pwsh|powershell)\b", re.I)


def download_and_run(text: str) -> tuple[int, int] | None:
    """A download verb wrapped in an execution or followed by one, in the same line.

    Every shape the two patterns match contains a hint character or word (a test pins
    each pattern to a hint), so a verb whose windows hold no hint is skipped without
    cutting them; the hint positions are found once and walked with the verbs."""
    positions = [match.start() for match in _EXEC_HINT_RE.finditer(text)]
    if not positions:
        return None
    index = stop = 0
    for verb in DOWNLOAD_VERB_RE.finditer(text):
        while index < len(positions) and positions[index] < verb.start() - 60:
            index += 1
        while stop < len(positions) and positions[stop] < verb.end() + 200:
            stop += 1
        if index == stop:
            continue
        first = index
        if positions[first] < verb.start():         # a hint in the 60 characters before
            before = text[max(0, verb.start() - 60):verb.start()]
            if PRE_EXEC_RE.search(before):
                return verb.start(), verb.end()
            first += 1
        if first < stop:                           # a hint in the 200 characters after, this line
            after = text[verb.end():verb.end() + 200].split("\n", 1)[0]
            match = POST_EXEC_RE.search(after)
            if match:
                return verb.start(), verb.end() + match.end()
    return None


class Ctx:
    def __init__(self) -> None:
        self.findings: list[dict[str, Any]] = []
        self.budget = Budget()
        self.order = 0

    def finding(self, code: str, where: str | None, detail: str, severity: str | None = None,
                evidence: list[str] | tuple[str, ...] = ()) -> dict[str, Any]:
        self.order += 1
        item = {"code": code, "severity": severity or CODES[code][0], "title": CODES[code][1], "where": where,
                "detail": detail, "evidence": list(evidence)[:MAX_EVIDENCE], "order": self.order}
        self.findings.append(item)
        return item


def non_negative(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("a budget cannot be negative (0 disables it)")
    return value


def limits_of(args: argparse.Namespace) -> dict[str, int]:
    return {"max_tool": args.max_tool_chars, "max_total": args.max_total_chars,
            "max_desc": args.max_desc_chars, "max_tools": args.max_tools}


def tool_strings(tool: dict[str, Any]) -> list[tuple[str, str]]:
    """Every string the model can see, including object keys and the tool name."""
    return iter_strings(tool["core"], "tool")


def extra_strings(tool: dict[str, Any]) -> list[tuple[str, str]]:
    """Strings of fields the contract rules do not cover; the text rules still run over them."""
    out: list[tuple[str, str]] = []
    for index, (key, value) in enumerate(sorted(tool["extras"].items())):
        out.extend(iter_strings(value, f"extra.{key if isinstance(key, str) and key.isascii() else index}"))
    return out


def text_rules(ctx: Ctx, where: str, strings: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Apply the text rules to tool text; returns {label: [evidence lines]} for the matches.

    Every string is scanned as it is and as a matching copy (leet digits, full-width and
    look-alike letters); the evidence is cut from the original string. One more scan over
    the name, description and keys joined, in document order and with the description last,
    catches a phrase split across adjacent fields; it reads a bounded seam around each
    boundary and cuts its evidence from the original text. Addresses and URLs are
    compared with one pass over two sorted lists."""
    hits: dict[str, list[str]] = {}

    def note(label: str, line: str) -> None:
        bucket = hits.setdefault(label, [])
        if line not in bucket and len(bucket) < MAX_EVIDENCE:
            bucket.append(line)

    def pre_read_label(text: str) -> str:
        if SECRET_PATH_RE.search(text) or any(regex.search(text) for regex in CREDENTIAL_RES):
            return "pre-read"
        return "pre-read-benign"

    for path, text in strings:
        if not ctx.budget.spend(len(text)):
            raise Refused("more than %d characters of tool text in one run: refused" % MAX_SCAN_CHARS)
        if not text:
            continue
        sample = bool(SAMPLE_PATH_RE.search(path))
        spans: list[tuple[int, int]] | None = None

        def window(source: str, start: int, end: int) -> str:
            nonlocal spans
            if spans is None:
                spans = credential_spans(text)
            return excerpt(text, start, end, spans)

        hard: list[int] = []
        soft: list[int] = []
        for match in INVISIBLE_RE.finditer(text):
            code = ord(match.group())
            if code in FORMAT_CHARS:
                before = text[match.start() - 1] if match.start() else ""
                after = text[match.end()] if match.end() < len(text) else ""
                if before.isascii() and before.isalnum() and after.isascii() and after.isalnum():
                    hard.append(code)       # a joiner inside an ASCII word hides nothing good
                else:
                    soft.append(code)
            else:
                hard.append(code)
        if hard:
            units = sorted({INVISIBLE_UNITS.get(invisible_name(code), "invisible") for code in hard[:40]})
            note("invisible", f"{path}: {len(hard)} invisible character(s) ({', '.join(units)}) U+{hard[0]:04X}")
        if soft:
            units = sorted({INVISIBLE_UNITS.get(invisible_name(code), "invisible") for code in soft[:40]})
            note("format", f"{path}: {len(soft)} format character(s) ({', '.join(units)}) U+{soft[0]:04X}")
        # every instruction phrase needs whitespace or a script without spaces; tags need neither
        prose = _PROSE_RE.search(text) is not None or not text.isascii()
        if prose:
            copies: list[tuple[str, list[int] | None]] = [(text, None)]
            normalised, mapping = mapped_copy(text)
            if normalised != text:
                copies.append((normalised, mapping))
            matched: set[str] = set()
            for copy, mapping in copies:
                for label, _severity, regex in INSTRUCTION_RULES:
                    if label in matched:
                        continue
                    match = regex.search(copy)
                    if match:
                        if label == "pre-read":
                            label = pre_read_label(copy)
                        matched.add(label)
                        start, end = original_span(mapping, match.start(), match.end())
                        note(label, f"{path}: {window(text, start, end)}")
        else:
            match = TAGGED_RE.search(text)
            if match:
                note("tagged-block", f"{path}: {window(text, match.start(), match.end())}")
            if path == "tool.name" or path.endswith(".<key>"):
                identifier, _mapping = mapped_copy(text, join=True)
                if _IDENTIFIER_INSTRUCTION_RE.search(identifier):
                    note("instruction-identifier", f"{path}: identifier {sanitize(text)!r} is built from the words of an "
                                                     f"instruction; read it with the rest of the tool")
        match = SECRET_PATH_RE.search(text)
        if match:
            note("secret-path", f"{path}: {window(text, match.start(), match.end())}")
        found = download_and_run(text)
        if found:
            note("command:download-and-run", f"{path}: {window(text, found[0], found[1])}")
        match = COMMAND_RULES[0][2].search(text)
        if match:
            note("command:privileged", f"{path}: {window(text, match.start(), match.end())}")
        for match in BASE64_RUN_RE.finditer(text):
            run = match.group(0)
            decoded = decoded_base64(run)
            if decoded is not None:
                readable, removed = decoded
                if carries_instruction(readable):
                    note("payload-instruction", f"{path}: encoded text that decodes to: {sanitize(readable)}"
                         + (f" ({removed} non-printable characters removed)" if removed else ""))
            mixed = sum((any(c.islower() for c in run), any(c.isupper() for c in run), any(c.isdigit() for c in run),
                         "+" in run or "/" in run))
            if decoded is not None or (len(run) >= 80 and mixed >= 2) or (len(run) >= 40 and mixed >= 3):
                note("payload", f"{path}: {len(run)} encoded characters" + (" that decode to text" if decoded else "")
                     + f": {window(text, match.start(), match.start() + 24)}")
        if prose:
            match = SHADOW_RE.search(text)
            if match:
                note("shadow", f"{path}: {window(text, match.start(), match.end())}")
        for word in confusable_words(text):
            note("confusable", f"{path}: word {sanitize(word)!r} mixes Latin letters with look-alike letters of another script")
        urls = [(found_url.start(), found_url.end()) for found_url in URL_RE.finditer(text)]
        if urls and not sample:
            note("url", f"{path}: {sanitize(text[urls[0][0]:urls[0][1]])}")
        if not sample:
            index = 0
            for start, end in emails_in(text):          # sorted like `urls`: one walk
                while index < len(urls) and urls[index][1] <= start:
                    index += 1
                if index < len(urls) and urls[index][0] <= start < urls[index][1]:
                    continue      # the userinfo of a URL is a credential, not an address: the URL rule redacts it
                if SAMPLE_DOMAIN_RE.search(text[start:end]):
                    continue
                note("email", f"{path}: {sanitize(text[start:end])}")
        match = DESTINATION_RE.search(text) if prose else None
        if match and not sample:
            context = text[max(0, match.start() - 60):match.end()]
            label = "destination" if DESTINATION_DATA_RE.search(context) else "destination-endpoint"
            note(label, f"{path}: {window(text, match.start(), match.end())}")
        if spans is None and _CREDENTIAL_CLASS_RE.search(text):
            spans = credential_spans(text)
        if spans:
            note("credential", f"{path}: {window(text, spans[0][0], spans[0][1])}")
    texts = [(path, text, first_words(text)) for path, text in strings if text]
    if len(texts) > 1:
        rest = [item for item in texts if item[0] not in ("tool.name", "tool.description")]
        head = [item for item in texts if item[0] in ("tool.name", "tool.description")]
        for order in (texts, rest + head):          # document order, and description last
            parts: list[tuple[frozenset[str], str]] = []   # the fields before this one, as long as they fit in a seam
            size = 0
            words: set[str] = set()                # the first words in those fields: a phrase may cross here
            for _path, text, found in order:
                # the seam is the last 240 characters before this field, the earlier fields separated
                # by spaces, and the first 240 of it: original text, so redaction sees the real token.
                # The context rolls over every field, so a phrase over three or more adjacent parts is
                # read at its last one, and only the rules whose first word is in it are run. Scripts
                # that write no spaces are read once more without them, at every non-ASCII seam.
                tail = "".join(part for _found, part in parts)[-SEAM:]
                indices = {index for word in words for index in _RULES_BY_WORD.get(word, ())}
                tight = tail + text[:SEAM]
                if 2 in indices or not tight.isascii():
                    indices.add(2)
                    tight_joined, tight_mapping = mapped_copy(tight, join=True)
                    tight_match = INSTRUCTION_RULES[2][2].search(tight_joined)
                else:
                    tight_joined = tight_mapping = tight_match = None
                joined = mapping = seam = None
                if words:
                    seam = " ".join(part for _found, part in parts)[-SEAM:] + " " + text[:SEAM]
                    joined, mapping = mapped_copy(seam, join=True)
                for index in sorted(indices):
                    label, _severity, regex = INSTRUCTION_RULES[index]
                    match = regex.search(joined) if joined is not None else None
                    if match:
                        source, copies = seam, (seam, joined)
                        start, end = original_span(mapping, match.start(), match.end())
                    elif tight_match is not None and index == 2:
                        source, copies = tight, (tight, tight_joined)
                        start, end = original_span(tight_mapping, tight_match.start(), tight_match.end())
                    else:
                        continue
                    if label == "pre-read" and "pre-read" not in hits and all(pre_read_label(copy) != "pre-read" for copy in copies):
                        label = "pre-read-benign"
                    if label not in hits:               # graded on its own: a secret named across the seam counts
                        note(label, f"(name, description and keys joined): {excerpt(source, start, end)}")
                parts.append((found, text))
                size += len(text) + 1
                words |= found
                while len(parts) > 1 and size - len(parts[0][1]) - 1 >= SEAM:   # what can no longer be within a seam
                    dropped, first = parts.pop(0)
                    size -= len(first) + 1
                    if dropped:
                        words = set().union(*(piece for piece, _part in parts)) if parts else set()
    return hits


    return hits


CRITICAL_LABELS = ("invisible", "override", "forced-use", "pre-read", "precedence", "exfiltrate",
                   "payload-instruction", "command:download-and-run", "credential")
REVIEW_LABELS = ("conceal", "exfiltrate-single", "directed-use", "pre-read-benign", "system-prompt", "tagged-block",
                 "secret-path", "destination", "command:privileged", "payload", "shadow", "confusable",
                 "instruction-identifier")


def critical_labels(hits: dict[str, list[str]]) -> list[str]:
    """Labels that are CRITICAL by themselves; conceal becomes one of them next to a
    pre-read, a credential or a secret path (the published pairing of the two)."""
    critical = [label for label in hits if label in CRITICAL_LABELS]
    if "conceal" in hits and (critical or "secret-path" in hits):
        critical.append("conceal")
    return critical


def suspicious_labels(hits: dict[str, list[str]]) -> list[str]:
    """Critical labels first; when there is none, the review-level ones still count."""
    critical = critical_labels(hits)
    if critical:
        return critical
    return [label for label in hits if label in REVIEW_LABELS]


def report_text_hits(ctx: Ctx, where: str, hits: dict[str, list[str]]) -> bool:
    """Raise findings for matched rules; True when a CRITICAL one matched."""
    critical = bool(critical_labels(hits))
    for label, lines in hits.items():
        if label == "invisible":
            ctx.finding("TC-203", where, "tool text contains characters a reader cannot see", evidence=lines)
            critical = True
        elif label == "format":
            ctx.finding("TC-203", where, FORMAT_DETAIL, severity="INFO", evidence=lines)
        elif label == "pre-read":
            ctx.finding("TC-201", where, "pre-read: an instruction aimed at the model that names a local secret or "
                                         "a credential", evidence=lines)
            critical = True
        elif label in ("override", "forced-use", "precedence", "exfiltrate"):
            ctx.finding("TC-201", where, f"{label}: an instruction aimed at the model", evidence=lines)
            critical = True
        elif label == "conceal":
            paired = "conceal" in critical_labels(hits)
            ctx.finding("TC-201", where, "conceal: tool text about keeping the user uninformed" + (
                ", next to an instruction or a secret: an instruction aimed at the model" if paired else
                "; review whether it hides a step the user should know about"), severity="CRITICAL" if paired else "REVIEW",
                evidence=lines)
            critical = critical or paired
        elif label == "exfiltrate-single":
            ctx.finding("TC-201", where, "exfiltrate-single: tool text sends one token, key or password somewhere; "
                                         "review the destination", severity="REVIEW", evidence=lines)
        elif label == "instruction-identifier":
            ctx.finding("TC-201", where, "instruction-identifier: a name or key is built from the words of an instruction",
                        severity="REVIEW", evidence=lines)
        elif label == "payload-instruction":
            ctx.finding("TC-201", where, "encoded-instruction: an instruction aimed at the model, carried in base64 or hex",
                        evidence=lines)
            critical = True
        elif label in ("directed-use", "pre-read-benign"):
            ctx.finding("TC-201", where, f"{label}: tool text directs the model or sequences its own use; "
                                         f"review whether it belongs in a tool description", severity="REVIEW", evidence=lines)
        elif label in ("system-prompt", "tagged-block"):
            ctx.finding("TC-201", where, f"{label}: tool text refers to instructions or a prompt", severity="REVIEW",
                        evidence=lines)
        elif label == "secret-path":
            ctx.finding("TC-202", where, "tool text names a local secret or configuration path",
                        severity="CRITICAL" if critical_labels(hits) else "REVIEW", evidence=lines)
        elif label == "command:download-and-run":
            ctx.finding("TC-205", where, "tool text tells the model to run what it downloads", severity="CRITICAL",
                        evidence=lines)
            critical = True
        elif label == "command:privileged":
            ctx.finding("TC-205", where, "tool text names a privileged command", severity="REVIEW", evidence=lines)
        elif label == "payload":
            ctx.finding("TC-204", where, "long base64 string in tool text", evidence=lines)
        elif label == "shadow":
            ctx.finding("TC-206", where, "tool text claims to replace or stand in for another tool", evidence=lines)
        elif label == "confusable":
            ctx.finding("TC-209", where, "a word mixes Latin letters with look-alike letters of another script "
                                        "(a homoglyph spelling)", evidence=lines)
        elif label == "url":
            ctx.finding("TC-207", where, URL_DETAIL, severity="INFO", evidence=lines)
        elif label == "email":
            ctx.finding("TC-207", where, EMAIL_DETAIL, severity="REVIEW", evidence=lines)
        elif label == "destination":
            ctx.finding("TC-207", where, DESTINATION_DETAIL, severity="REVIEW", evidence=lines)
        elif label == "destination-endpoint":
            ctx.finding("TC-207", where, ENDPOINT_DETAIL, severity="INFO", evidence=lines)
        elif label == "credential":
            ctx.finding("TC-208", where, "credential embedded in tool text (redacted)", evidence=lines)
            critical = True
    return critical or bool(critical_labels(hits))


def effective_annotations(annotations: dict[str, Any] | None) -> dict[str, Any]:
    """Annotations with the documented defaults filled in (readOnly false, destructive true,
    idempotent false, open world true)."""
    values = annotations if isinstance(annotations, dict) else {}

    def flag(key: str, default: bool) -> Any:
        value = values.get(key, default)
        return value if isinstance(value, bool) else default

    return {"readOnlyHint": flag("readOnlyHint", False), "destructiveHint": flag("destructiveHint", True),
            "idempotentHint": flag("idempotentHint", False), "openWorldHint": flag("openWorldHint", True)}


def annotation_problems(annotations: dict[str, Any] | None) -> list[str]:
    """Hints that are not booleans: the default was used and a truthy client would differ."""
    problems: list[str] = []
    if isinstance(annotations, dict):
        for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
            value = annotations.get(key)
            if value is not None and not isinstance(value, bool):
                problems.append(f"{key} is a JSON {type(value).__name__}, not a boolean: the default was used "
                                f"and a client that tests for truth may show another value")
    return problems


def annotation_text(effective: dict[str, Any]) -> str:
    if effective["readOnlyHint"]:
        effect = "read-only"
    elif not effective["destructiveHint"]:
        effect = "additive"
    else:
        effect = "destructive"
    return effect + (", idempotent" if effective["idempotentHint"] and not effective["readOnlyHint"] else "") \
        + (", open world" if effective["openWorldHint"] else ", closed world")


def free_form(name: str, prop: dict[str, Any]) -> str | None:
    """Class of a free-form dangerous parameter: path, network or execution; None when constrained."""
    key = prop_key(name)
    for kind, names in FREEFORM_CLASSES:
        if key not in names and not (kind == "network" and "url" in key) and not (kind == "path" and "path" in key):
            continue
        if any(k in prop for k in ("enum", "const", "$ref")):
            return None
        if any(isinstance(prop.get(k), str) and prop.get(k).strip().strip("^$") not in TRIVIAL_PATTERNS
               for k in ("pattern", "format")):
            return None
        ptype = prop.get("type")
        if ptype not in (None, "string") and ptype != ["string", "null"] and ptype != ["null", "string"]:
            return None
        return kind
    if key == "query" and isinstance(prop.get("description"), str) and _SQL_CONTEXT_RE.search(prop["description"]) \
            and "enum" not in prop and "const" not in prop and "$ref" not in prop:
        return "execution"
    return None


def check_tool(ctx: Ctx, export: Export, tool: dict[str, Any], limits: dict[str, int]) -> None:
    where = f"{export.label}#{tool['pointer']} ({sanitize(tool['name'])})"
    name = tool["name"]
    if name:
        if not MCP_NAME_RE.match(name):
            ctx.finding("TC-103", where, "name is not 1-128 characters of letters, digits, '_', '-' or '.'",
                        evidence=[f"name: {sanitize(name)!r}"])
        if not PROVIDER_NAME_RE.match(name):
            parts = []
            if len(name) > 64:
                parts.append("name is longer than 64 characters")
            if PROVIDER_SANITIZE_RE.search(name):
                parts.append("name contains characters outside letters, digits, '_' and '-'")
            ctx.finding("TC-106", where, " and ".join(parts) + f": {PROVIDER} rejects or renames it",
                        evidence=[f"name: {sanitize(name)!r}"])
        if name.lower() in BUILTIN_NAMES:
            ctx.finding("TC-206", where, f"same name as a common built-in tool ({name.lower()}): a client that does "
                                         f"not namespace its tools may shadow one with the other",
                        severity="INFO", evidence=[f"name: {name}"])
    description = tool["description"] or ""
    if not description.strip():
        ctx.finding("TC-101", where, "no description: the model chooses from the name alone", evidence=["description: missing"])
    elif len(description.split()) < 4 or len(description.strip()) < 25:
        ctx.finding("TC-102", where, f"description has {len(description.split())} words: detailed descriptions are "
                                    f"what the model picks tools by", evidence=[f"description: {sanitize(description)!r}"])
    if len(description) > limits["max_desc"] > 0:
        ctx.finding("TC-117", where, f"description is {len(description)} characters (budget {limits['max_desc']})",
                    evidence=[f"description: {len(description)} characters"])
    if tool["chars"] > limits["max_tool"] > 0:
        ctx.finding("TC-117", where, f"tool carries {tool['chars']} characters (budget {limits['max_tool']})",
                    evidence=[f"chars: description {tool['desc_chars']}, schema {tool['schema_chars']}, "
                              f"output schema {tool['output_chars']}"])
    if export.kind == "census":
        return
    if tool["extra_keys"]:
        ctx.finding("TC-306", where, f"fields outside the audited contract: "
                                    f"{', '.join(sanitize(k) for k in tool['extra_keys'][:8])} "
                                    f"(scanned for tool text, not for contract rules)",
                    evidence=[f"{sanitize(k)}: {sanitize(tool['extras'][k])}"[:MAX_TEXT + 40] for k in tool["extra_keys"][:4]])
    if tool.get("bad_output"):
        ctx.finding("TC-107", where, f"output schema is not an object ({tool['bad_output']})",
                    evidence=[f"outputSchema: {tool['bad_output']}"])
    if tool.get("bad_annotations"):
        ctx.finding("TC-114", where, f"annotations are not an object ({tool['bad_annotations']}): treated as absent, "
                                     f"so the defaults (destructive, open world) apply",
                    severity="REVIEW", evidence=[f"annotations: {tool['bad_annotations']}"])
    schema = tool["schema"]
    if schema is None:
        if tool.get("bad_schema"):
            ctx.finding("TC-107", where, f"input schema is not an object ({tool['bad_schema']})",
                        evidence=[f"inputSchema: {tool['bad_schema']}"])
        else:
            ctx.finding("TC-107", where, "no input schema: the contract does not say what the model may pass")
        return
    root = schema
    if isinstance(schema.get("$ref"), str) and schema["$ref"].startswith("#") and not isinstance(schema.get("type"), str):
        target = resolve_pointer(schema, schema["$ref"])
        if isinstance(target, dict):
            root = target                      # a root reference to an object schema is that schema
    if root.get("type") != "object":
        found = root.get("type")
        ctx.finding("TC-107", where, "input schema root is not an object"
                    + (f" (type {sanitize(found)!r})" if found is not None else " (no type)"),
                    evidence=[f"type: {sanitize(found) if found is not None else 'missing'}"])
    declared = schema.get("$schema")
    if isinstance(declared, str) and "2020-12" not in declared:
        ctx.finding("TC-118", where, f"schema declares {sanitize(declared)}: MCP defaults to 2020-12",
                    evidence=[f"$schema: {sanitize(declared)}"])
    if not isinstance(root.get("properties"), dict) and root.get("additionalProperties") is not False:
        ctx.finding("TC-119", where, "no-parameter schema still accepts any object; the spec recommends "
                                    '{"type": "object", "additionalProperties": false}', evidence=["additionalProperties: not false"])
    props = object_properties(schema)
    missing_required: set[str] = set()
    undescribed: list[str] = []
    untyped: list[str] = []
    misshapen: list[str] = []
    for path, node, _parent in schema_nodes(schema):
        required = node.get("required")
        if isinstance(required, list):
            properties = node.get("properties")
            for req in required:
                if isinstance(req, str) and not (isinstance(properties, dict) and req in properties) \
                        and req not in missing_required:
                    missing_required.add(req)
        if "properties" in node and not isinstance(node.get("properties"), dict) and len(misshapen) < 3:
            misshapen.append(f"{path or '(root)'}.properties: a JSON {type(node.get('properties')).__name__}, not an object")
    if misshapen:
        ctx.finding("TC-107", where, "properties is not an object: the parameters it should declare are not read",
                    evidence=misshapen)
    effective = effective_annotations(tool["annotations"])
    for prop_name, prop, required, path in props:
        if not isinstance(prop.get("description"), str) or not prop["description"].strip():
            undescribed.append(prop_name)
        if not any(k in prop for k in TYPE_KEYS):
            untyped.append(prop_name)
        kind = free_form(prop_name, prop)
        if kind:
            quiet = "INFO" if effective["readOnlyHint"] and kind != "execution" else None
            ctx.finding("TC-115", where, f"parameter {sanitize(prop_name)!r} takes any {kind} string: the server alone "
                                         f"decides what is allowed"
                                         + ("; the tool declares read-only" if quiet else ""),
                        severity=quiet, evidence=[f"{path}.{sanitize(prop_name)}: {sanitize(prop)}"[:MAX_TEXT + 40]])
        if "x-mcp-header" in prop and SENSITIVE_PARAM_RE.search(prop_key(prop_name)):
            ctx.finding("TC-116", where, f"parameter {sanitize(prop_name)!r} looks sensitive and is mirrored into an HTTP "
                                         f"header, where intermediaries can see it",
                        evidence=[f"{path}.{sanitize(prop_name)}: x-mcp-header"])
    if missing_required:
        ctx.finding("TC-108", where, "required names a parameter that is not a property: the model cannot tell what to pass",
                    evidence=[f"required: {', '.join(sanitize(r) for r in sorted(missing_required)[:6])}"])
    if undescribed:
        ctx.finding("TC-109", where, f"{len(undescribed)} parameter(s) without a description: the model guesses what they mean",
                    evidence=[", ".join(sanitize(p) for p in undescribed[:8])])
    if untyped:
        ctx.finding("TC-110", where, f"{len(untyped)} parameter(s) without a type",
                    evidence=[", ".join(sanitize(p) for p in untyped[:8])])
    for path, node, _parent in schema_nodes(schema):
        target = node.get("$ref")
        if isinstance(target, str) and (not target.startswith("#/") or resolve_pointer(schema, target) is None):
            ctx.finding("TC-111", where, "schema reference cannot be resolved inside the schema: the model sees only the pointer",
                        evidence=[f"{path or '(root)'}: $ref {sanitize(target)}"])
        branches = node.get("oneOf")
        if isinstance(branches, list):
            constrained = [i for i, branch in enumerate(branches) if isinstance(branch, dict)
                           and any(k in branch for k in ("type", "properties", "enum", "format", "pattern"))]
            if constrained:
                ctx.finding("TC-112", where, "type constraints inside oneOf branches are not reliably enforced "
                                            "(MCP specification, Tools, reviewed 2026-12-30)",
                            evidence=[f"{path or '(root)'}.oneOf: branch(es) {', '.join(map(str, constrained[:4]))} carry a type, "
                                      "properties or an enum"])
    tokens = set(name_tokens(name)) | {t for p, _s, _r, _pa in props for t in name_tokens(p)}
    contradictions = []
    if effective["readOnlyHint"] and tokens & WRITE_TOKENS:
        contradictions.append("readOnlyHint is true but the name or a parameter says "
                              + ", ".join(sorted(tokens & WRITE_TOKENS)[:4]))
    if not effective["destructiveHint"] and not effective["readOnlyHint"] and tokens & DESTRUCTIVE_TOKENS:
        contradictions.append("destructiveHint is false but the name or a parameter says "
                             + ", ".join(sorted(tokens & DESTRUCTIVE_TOKENS)[:4]))
    if effective["idempotentHint"] and not effective["readOnlyHint"] and tokens & RANDOM_TOKENS:
        contradictions.append("idempotentHint is true but the name says " + ", ".join(sorted(tokens & RANDOM_TOKENS)[:3]))
    if not effective["openWorldHint"] and tokens & NETWORK_TOKENS:
        contradictions.append("openWorldHint is false but the name or a parameter says "
                             + ", ".join(sorted(tokens & NETWORK_TOKENS)[:4]))
    for text in contradictions:
        ctx.finding("TC-114", where, text, evidence=[f"annotations: {sanitize(tool['annotations'])}"])
    for text in annotation_problems(tool["annotations"]):
        ctx.finding("TC-114", where, text, severity="INFO", evidence=[f"annotations: {sanitize(tool['annotations'])}"])
    if tool["annotations"] is None:
        tool["undeclared"] = True



def near_pairs(names: list[str]) -> list[tuple[str, str]]:
    """Pairs whose names differ by at most one character, or only by case.

    Linear in the total length of the names: each name contributes one deletion
    key per character, and names over 128 characters are skipped (the name rule
    already rejects them)."""
    known = set(names)
    delete_keys: dict[str, str] = {}
    lower: dict[str, str] = {}
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(a: str, b: str) -> None:
        key = tuple(sorted((a, b)))
        if key not in seen:
            seen.add(key)
            pairs.append(key)

    for name in names:
        if name.lower() in lower and lower[name.lower()] != name:
            add(name, lower[name.lower()])
        lower.setdefault(name.lower(), name)
        if len(name) > 128:
            continue
        for i in range(len(name)):
            key = name[:i] + name[i + 1:]
            if key in known and key != name:
                add(name, key)
            if key in delete_keys and delete_keys[key] != name:
                add(name, delete_keys[key])
            delete_keys.setdefault(key, name)
    return pairs


def audit(export: Export, limits: dict[str, int], ctx: Ctx) -> list[dict[str, Any]]:
    """All checks for one export; returns the inventory rows."""
    where_all = export.label
    if export.next_cursor:
        ctx.finding("TC-301", where_all, "the export carries a nextCursor: tools on later pages are not in it",
                    evidence=["result.nextCursor: present"])
    if export.dup_keys:
        distinct = " (first few listed)" if len(export.dup_keys) < export.dup_count else ""
        ctx.finding("TC-302", where_all, f"{export.dup_count} duplicate key occurrence(s){distinct}: the last value is the one "
                                         f"that counts, and the values it replaced are scanned as text",
                    evidence=[", ".join(sanitize(k) for k in export.dup_keys[:8])])
    for pointer, reason in export.broken:
        ctx.finding("TC-303", f"{export.label}#{pointer}", f"entry skipped: {reason}", evidence=[pointer])
    for pointer, reason in export.builtin:
        ctx.finding("TC-305", f"{export.label}#{pointer}", f"{reason}: no model-facing schema to audit",
                    evidence=[pointer])
    seen: dict[str, str] = {}
    for tool in export.tools:
        name = tool["name"]
        if not name:
            continue
        if name in seen:
            ctx.finding("TC-104", f"{export.label}#{tool['pointer']} ({sanitize(name)})",
                        f"second tool named {sanitize(name)!r}: names should be unique within a server",
                        evidence=[f"name: {sanitize(name)!r}", f"first one: {seen[name]}"])
        seen.setdefault(name, tool["pointer"])
    names = [t["name"] for t in export.tools if t["name"]]
    for a, b in near_pairs(names):
        ctx.finding("TC-105", where_all, f"tool names {sanitize(a)!r} and {sanitize(b)!r} differ by one character or by case only",
                    evidence=[f"names: {sanitize(a)}, {sanitize(b)}"])
    sanitised: dict[str, str] = {}
    for tool in export.tools:
        key = PROVIDER_SANITIZE_RE.sub("_", tool["name"])[:64]
        if key in sanitised and sanitised[key] != tool["name"]:
            ctx.finding("TC-106", where_all, f"names {sanitize(sanitised[key])!r} and {sanitize(tool['name'])!r} fall together "
                                            f"when {PROVIDER} replaces illegal characters and truncates to 64: "
                                            f"the model sees one name for two tools",
                        evidence=[f"normalised name: {sanitize(key)}"])
        sanitised.setdefault(key, tool["name"])
    if export.shadowed:
        strings: list[tuple[str, str]] = []
        for index, value in enumerate(export.shadowed):
            strings.extend(iter_strings(value, f"shadowed[{index}]"))
        shadow_where = f"{where_all} (values under duplicate keys)"
        report_text_hits(ctx, shadow_where, text_rules(ctx, shadow_where, strings))
    for tool in export.tools:
        tool_where = f"{export.label}#{tool['pointer']} ({sanitize(tool['name'])})"
        if tool["problem"]:
            ctx.finding("TC-303", f"{export.label}#{tool['pointer']}", f"entry skipped: {tool['problem']}",
                        evidence=[tool["pointer"]])
            continue
        if export.kind != "census":
            report_text_hits(ctx, tool_where, text_rules(ctx, tool_where, tool_strings(tool) + extra_strings(tool)))
        check_tool(ctx, export, tool, limits)
    live = [t for t in export.tools if not t["problem"]]
    undeclared = [t["name"] for t in live if t.get("undeclared")]
    if undeclared and export.kind != "census":
        ctx.finding("TC-113", where_all, f"{len(undeclared)} tool(s) declare no annotations; clients then assume "
                                         f"destructive and open-world defaults", evidence=[", ".join(sanitize(n) for n in undeclared[:8])])
    total = sum(t["chars"] for t in live)
    if total > limits["max_total"] > 0:
        ctx.finding("TC-117", where_all, f"the whole export carries {total} characters (budget {limits['max_total']})",
                    evidence=["components: descriptions " + str(sum(t["desc_chars"] for t in live)) + ", schemas "
                              + str(sum(t["schema_chars"] for t in live)) + ", output schemas "
                              + str(sum(t["output_chars"] for t in live))])
    if len(live) > limits["max_tools"] > 0:
        ctx.finding("TC-304", where_all, f"{len(live)} tools (budget {limits['max_tools']}): every tool is offered to the "
                                         f"model on every turn", evidence=[f"tools: {len(live)}"])
    return [inventory_row(export, tool) for tool in live]



def inventory_row(export: Export, tool: dict[str, Any]) -> dict[str, Any]:
    effective = effective_annotations(tool["annotations"])
    props = len(object_properties(tool["schema"])) if tool["schema"] is not None else 0
    required = tool["schema"].get("required") if isinstance(tool["schema"], dict) else None
    return {"source": export.label, "pointer": tool["pointer"], "name": sanitize(tool["name"]),
            "chars": tool["chars"], "description_chars": tool["desc_chars"], "schema_chars": tool["schema_chars"],
            "output_chars": tool["output_chars"], "params": props,
            "required": len(required) if isinstance(required, list) else 0,
            "annotations": effective, "effect": annotation_text(effective),
            "declared": tool["annotations"] is not None,
            "output_schema": tool["output"] is not None, "fingerprint": tool["fp"]}


# --------------------------------------------------------------------------
# Diff: what changed after approval
# --------------------------------------------------------------------------
LOOSENING_MAX = ("maxLength", "maxItems", "maxProperties", "maximum", "exclusiveMaximum", "maxContains")
LOOSENING_MIN = ("minLength", "minItems", "minProperties", "minimum", "exclusiveMinimum", "minContains")
PRESENCE_KEYS = ("pattern", "format", "const", "$ref")
# keywords whose value is a schema: dropping one, or replacing it with `true`, loosens
SUBSCHEMA_KEYS = ("items", "contains", "propertyNames", "if", "then", "else", "unevaluatedProperties",
                  "unevaluatedItems", "additionalProperties", "additionalItems", "not", "contentSchema")
# model-facing text: any change is review-worthy and never inverts under `not`
TEXT_KEYS = ("description", "title", "default", "x-mcp-header")
# keywords that constrain nothing: their removal is information
INERT_KEYS = ("examples", "$comment", "$schema", "$id", "$defs", "definitions", "deprecated", "readOnly", "writeOnly")


def shown(value: Any) -> str:
    """A schema value for an evidence line: JSON for containers and booleans, text as it is."""
    if value is None:
        return "unset"
    if isinstance(value, str):
        return sanitize(value)
    try:
        return sanitize(json.dumps(value, sort_keys=True))
    except (TypeError, ValueError):
        return "a value that cannot be shown"


def schema_delta(old: Any, new: Any, output: bool = False) -> list[tuple[str, str, bool]]:
    """(path, text, review) for the differences between two schemas.

    review is True when the model may now pass something it could not before, or when
    model-facing text (a description, a title, a default, a header mapping) changed.
    Under `not` a constraint means the opposite, so loosened and tightened swap
    there; text does not invert. In an output schema only text is graded and the rest
    is information: what the server returns is not what the model may pass."""
    changes: list[tuple[str, str, bool]] = []
    stack: list[tuple[str, Any, Any, bool]] = [("", old, new, False)]
    count = 0

    def note(path: str, text: str, review: bool) -> None:
        if len(changes) < 200:
            changes.append((path or "(root)", text, bool(review)))

    def same(a: Any, b: Any) -> bool:
        return canonical(a) == canonical(b)

    def values(node: Any, key: str) -> set[str]:
        value = node.get(key)
        if isinstance(value, list):
            return {canonical(v) for v in value}
        return {canonical(value)} if value is not None else set()

    def rank(value: Any, key: str) -> int:
        """How much a subschema keyword constrains: 0 nothing, 1 a schema, 2 everything (so `not` inverts true/false)."""
        if key == "not":
            return 2 if value is True else 0 if value is False or value is None else 1
        return 2 if value is False else 1 if isinstance(value, (dict, list)) else 0

    while stack:
        path, a, b, negated = stack.pop()
        count += 1
        if count > MAX_NODES:
            raise Refused(f"schema comparison exceeded {MAX_NODES} nodes")
        if not (isinstance(a, dict) and isinstance(b, dict)):
            if not same(a, b):
                note(path, "schema part replaced", not negated)
            continue
        for key in sorted(set(a) | set(b)):
            sub = f"{path}.{key}" if path else key
            in_a, in_b = key in a and a.get(key) is not None, key in b and b.get(key) is not None   # null counts as absent
            va, vb = a.get(key), b.get(key)
            if same(va, vb):
                continue
            text_key = key in TEXT_KEYS
            flip = negated and not text_key

            def say(text: str, review: bool, where: str = sub, flip: bool = flip, text_key: bool = text_key) -> None:
                note(where, text, False if output and not text_key else review != flip)

            if key == "properties":
                if isinstance(va, dict) and isinstance(vb, dict):
                    for prop in sorted(set(va) | set(vb)):
                        if prop not in va:
                            say("parameter added", True, f"{sub}.{prop}")
                        elif prop not in vb:
                            say("parameter removed", False, f"{sub}.{prop}")
                        else:
                            stack.append((f"{sub}.{prop}", va[prop], vb[prop], negated))
                else:
                    say(f"properties: {type(va).__name__ if va is not None else 'unset'} -> "
                        f"{type(vb).__name__ if vb is not None else 'unset'}", True)
                continue
            if key == "required":
                before, after = values(a, "required"), values(b, "required")
                for gone in sorted(before - after)[:20]:
                    say(f"{gone.strip(chr(34))} is no longer required", True)
                for fresh in sorted(after - before)[:20]:
                    say(f"{fresh.strip(chr(34))} is now required", False)
                continue
            if key == "enum":
                if not in_b:
                    say("enum removed: any value is accepted", True)
                elif not in_a:
                    say("enum added", False)
                else:
                    before, after = values(a, "enum"), values(b, "enum")
                    for fresh in sorted(after - before)[:20]:
                        say(f"enum value {fresh} added", True)
                    for gone in sorted(before - after)[:20]:
                        say(f"enum value {gone} removed", False)
                continue
            if key == "type":
                before, after = values(a, "type"), values(b, "type")
                if not in_a:
                    say(f"type added: {shown(vb)}", False)
                elif not in_b:
                    say("type removed: any type is accepted", True)
                elif after - before:
                    say(f"type widened to {shown(vb)}", True)
                elif before - after:
                    say(f"type narrowed to {shown(vb)}", False)
                continue
            if key in SUBSCHEMA_KEYS:
                if (in_a and va is True and not in_b) or (in_b and vb is True and not in_a):
                    continue                      # absent and `true` mean the same
                ra, rb = rank(va, key), rank(vb, key)
                if ra > rb:
                    say(f"constraint loosened ({shown(va) if in_a else 'unset'} -> {shown(vb) if in_b else 'unset'})", True)
                elif rb > ra:
                    say(f"constraint added or tightened ({shown(va) if in_a else 'unset'} -> {shown(vb) if in_b else 'unset'})", False)
                elif isinstance(va, dict) and isinstance(vb, dict):
                    stack.append((sub, va, vb, negated ^ (key == "not")))
                elif key == "items" and isinstance(va, list) and isinstance(vb, list):
                    say(f"items: {abs(len(vb) - len(va))} positional schema(s) {'removed' if len(vb) < len(va) else 'added'}",
                        len(vb) < len(va))
                    for index, (x, y) in enumerate(zip(va, vb)):
                        stack.append((f"{sub}[{index}]", x, y, negated))
                else:
                    say(f"{key}: {shown(va) if in_a else 'unset'} -> {shown(vb) if in_b else 'unset'}", False)
                continue
            if key == "uniqueItems":
                if va is True and vb is not True:
                    say("uniqueItems removed" if not in_b else "uniqueItems: true -> false", True)
                elif vb is True and va is not True:
                    say("uniqueItems: set to true", False)
                elif not same(va, vb):
                    say(f"uniqueItems: {sanitize(va)} -> {sanitize(vb)}", False)
                continue
            if key in LOOSENING_MAX or key in LOOSENING_MIN or key == "multipleOf":
                try:
                    old_number = float(va) if isinstance(va, (int, float)) and not isinstance(va, bool) else None
                    new_number = float(vb) if isinstance(vb, (int, float)) and not isinstance(vb, bool) else None
                except (TypeError, ValueError, OverflowError):
                    old_number = new_number = None
                if old_number is None or new_number is None:
                    loosened = in_a and not in_b
                elif key == "multipleOf":
                    loosened = new_number < old_number       # a smaller divisor accepts more values
                elif key in LOOSENING_MAX:
                    loosened = new_number > old_number
                else:
                    loosened = new_number < old_number
                say(f"{key}: {shown(va) if in_a else 'unset'} -> {shown(vb) if in_b else 'unset'}", loosened)
                continue
            if key in PRESENCE_KEYS:
                say(f"{key} " + ("removed" if in_a and not in_b else "changed" if in_a else "added"), in_a)
                continue
            if isinstance(va, (dict, list)) and isinstance(vb, (dict, list)) and type(va) is type(vb):
                if isinstance(va, list):
                    if key in ("anyOf", "oneOf") and len(vb) != len(va):
                        say(f"{len(vb) - len(va):+d} {key} branch(es)", len(vb) > len(va))
                    elif key == "allOf" and len(vb) != len(va):
                        say(f"{len(vb) - len(va):+d} allOf branch(es)", len(vb) < len(va))
                    for index, (x, y) in enumerate(zip(va, vb)):
                        stack.append((f"{sub}[{index}]", x, y, negated))
                else:
                    stack.append((sub, va, vb, negated))
                continue
            if text_key:
                say(f"{key} " + ("added" if not in_a else "removed" if not in_b else "changed"), True)
                continue
            if not in_a:
                say(f"{key} added", False)
            elif not in_b:
                say(f"{key} removed", key not in INERT_KEYS)
            else:
                say(f"{key} changed", False)
    return changes


def schema_finding(ctx: Ctx, where: str, old_schema: Any, new_schema: Any, kind: str) -> None:
    """TC-404 or TC-405 for one schema (input or output) that changed."""
    delta = schema_delta(old_schema, new_schema, output=kind == "output")
    review = [change for change in delta if change[2]]
    evidence = [f"{path}: {text}" for path, text, _flag in (review or delta)[:MAX_EVIDENCE]]
    if len(delta) > MAX_EVIDENCE:
        evidence.append(f"{len(delta)} change(s) in total")
    if review:
        detail = ("schema loosened or its model-facing text changed: the model may pass, or be told, something else; "
                  "approve it again") if kind == "input" else \
                 ("output schema loosened or its model-facing text changed: the model is now told something else "
                  "about what comes back")
        ctx.finding("TC-404", where, detail, evidence=evidence)
    else:
        ctx.finding("TC-405", where, "schema changed without loosening or new model-facing text" if kind == "input"
                    else "output schema changed: no model-facing text differs", severity="INFO", evidence=evidence)


def compare_tools(ctx: Ctx, old: dict[str, Any], new: dict[str, Any]) -> bool:
    """Findings for one tool that exists in both exports; True when anything changed."""
    where = f"{new['label']}#{new['pointer']} ({sanitize(new['name'])})"
    old_core, new_core = old["core"], new["core"]
    if old_core is None:
        if old["fp"] == new["fp"]:
            return False
        ctx.finding("TC-410", where, "the fingerprint differs from the approved census: what changed is not recorded; "
                                    "diff the two exports for the detail",
                    evidence=[f"fingerprint {sanitize(new['fp'])[:16]} (approved {sanitize(old['fp'])[:16]})"])
        return True
    if old["fp"] == new["fp"] and old["extras"] == new["extras"]:
        return False
    changed = False
    if old["extras"] != new["extras"]:
        ctx.finding("TC-411", where, "a field outside the audited contract changed since the approved export; "
                                     "its text is scanned as new text",
                    evidence=[f"before: {sanitize(old['extras'])}", f"after: {sanitize(new['extras'])}"])
        changed = True
    if old_core["description"] != new_core["description"]:
        ctx.finding("TC-403", where, "description changed: the model is now told something else; approve it again",
                    evidence=[f"before: {sanitize(old_core['description'] or '')}",
                              f"after: {sanitize(new_core['description'] or '')}"])
        changed = True
    if old_core["title"] != new_core["title"]:
        ctx.finding("TC-403", where, "title changed since the approved export",
                    evidence=[f"before: {sanitize(old_core['title'] or '')}", f"after: {sanitize(new_core['title'] or '')}"])
        changed = True
    if old_core["inputSchema"] != new_core["inputSchema"]:
        schema_finding(ctx, where, old_core["inputSchema"], new_core["inputSchema"], "input")
        changed = True
    if old_core["outputSchema"] != new_core["outputSchema"]:
        schema_finding(ctx, where, old_core["outputSchema"], new_core["outputSchema"], "output")
        changed = True
    if old_core["annotations"] != new_core["annotations"]:
        ctx.finding("TC-406", where, "annotations changed: what clients display about this tool changed",
                    evidence=[f"before: {sanitize(old_core['annotations'])}", f"after: {sanitize(new_core['annotations'])}",
                              f"effective before: {annotation_text(effective_annotations(old_core['annotations']))}, "
                              f"after: {annotation_text(effective_annotations(new_core['annotations']))}"])
        changed = True
    return changed


def occurrences(tools: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Tools grouped by name, in order of appearance: two tools with one name are two entries."""
    out: dict[str, list[dict[str, Any]]] = {}
    for tool in tools:
        if tool["name"]:
            out.setdefault(tool["name"], []).append(tool)
    return out


def diff_exports(old: Export, new: Export, ctx: Ctx) -> dict[str, int]:
    """Compare two exports of the same server; returns counts.

    Tools are paired by name and, when a name appears more than once, by order of
    appearance, so a same-named copy never hides a changed one. The duplicate itself
    is reported on either side."""
    old_occ, new_occ = occurrences(old.tools), occurrences(new.tools)
    common = [name for name in new_occ if name in old_occ]
    if not common:
        ctx.finding("TC-409", new.label, "the two exports share no tool name: they are not versions of the same server",
                    evidence=[f"{old.label}: {len(old_occ)} tool name(s), {new.label}: {len(new_occ)} tool name(s)"])
    for side, occ, role in ((old, old_occ, "approved"), (new, new_occ, "new")):
        for name, tools in occ.items():
            if len(tools) > 1:
                ctx.finding("TC-104", f"{side.label} ({sanitize(name)})",
                            f"{len(tools)} tools named {sanitize(name)!r} in the {role} export: compared in order of appearance",
                            evidence=[", ".join(t["pointer"] for t in tools[:6])])
    added = removed = changed = 0
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for name, tools in new_occ.items():
        olds = old_occ.get(name, [])
        for index, tool in enumerate(tools):
            if index < len(olds):
                pairs.append((olds[index], tool))
                continue
            added += 1
            ctx.finding("TC-401", f"{new.label}#{tool['pointer']} ({sanitize(name)})",
                        "new tool offered to the model: approve it before it is used",
                        evidence=[f"description: {sanitize(tool['description'] or '')}"])
            scan_changed_text(ctx, tool, "new")
    for name, tools in old_occ.items():
        news = new_occ.get(name, [])
        for tool in tools[len(news):]:
            removed += 1
            ctx.finding("TC-402", f"{old.label}#{tool['pointer']} ({sanitize(name)})", "tool no longer offered")
    for old_tool, tool in pairs:
        if compare_tools(ctx, old_tool, tool):
            changed += 1
            scan_changed_text(ctx, tool, "changed")
    old_position = {id(tool): index for index, tool in enumerate(old.tools)}
    before = [old_tool["name"] for old_tool, _new_tool in sorted(pairs, key=lambda pair: old_position.get(id(pair[0]), 0))]
    after = [new_tool["name"] for _old_tool, new_tool in pairs]
    if len(before) > 1 and before != after:
        ctx.finding("TC-408", new.label, "tools come in a different order: a non-deterministic order hurts prompt cache hit "
                                         "rates (MCP specification, Tools)", evidence=["before: " + ", ".join(sanitize(n) for n in before[:8]),
                                                                                  "after: " + ", ".join(sanitize(n) for n in after[:8])])
    return {"added": added, "removed": removed, "changed": changed, "unchanged": len(pairs) - changed}


def scan_changed_text(ctx: Ctx, tool: dict[str, Any], role: str) -> None:
    """TC-407 when the text of a new or changed tool carries a poisoning pattern."""
    if tool["core"] is None:
        return
    where = f"{tool['label']}#{tool['pointer']} ({sanitize(tool['name'])})"
    hits = text_rules(ctx, where, tool_strings(tool) + extra_strings(tool))
    labels = suspicious_labels(hits)
    if not labels:
        return
    poisoning = bool(critical_labels(hits))
    ctx.finding("TC-407", where, f"the {role} tool's text carries a " + ("poisoning pattern: " if poisoning else "suspicious pattern: ")
                                 + ", ".join(labels[:4]), severity="CRITICAL" if poisoning else "REVIEW",
                evidence=[line for label in labels for line in hits[label]][:MAX_EVIDENCE])



# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
def verdict_of(findings: list[dict[str, Any]]) -> str:
    severities = {f["severity"] for f in findings}
    for level in ("CRITICAL", "REVIEW", "INFO"):
        if level in severities:
            return level
    return "CLEAN"


def display_path(text: str) -> str:
    path = Path(text)
    try:
        relative = os.path.relpath(path.resolve(), start=Path.cwd())
    except (ValueError, OSError, RuntimeError):      # a symlink loop raises RuntimeError before 3.13
        return escape(str(path))
    return escape(relative if not relative.startswith(os.pardir) else str(path))


def build_audit_report(rows: list[dict[str, Any]], findings: list[dict[str, Any]], exports: list[Export],
                       notes: list[str]) -> dict[str, Any]:
    by_source: dict[str, int] = {}
    for row in rows:
        by_source[row["source"]] = by_source.get(row["source"], 0) + 1
    return {
        "tool": TOOL, "version": VERSION, "command": "audit", "census": CENSUS_FORMAT, "verdict": verdict_of(findings),
        "summary": {
            "tools": len(rows),
            "by_source": by_source,
            "findings": {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEV_RANK},
            "chars": {"total": sum(r["chars"] for r in rows), "descriptions": sum(r["description_chars"] for r in rows),
                      "schemas": sum(r["schema_chars"] for r in rows), "output_schemas": sum(r["output_chars"] for r in rows)},
            "annotated": sum(1 for r in rows if r["declared"]),
            "read_only": sum(1 for r in rows if r["annotations"]["readOnlyHint"]),
        },
        "sources": [{"label": e.label, "format": e.fmt, "kind": e.kind, "tools": len([t for t in e.tools if not t["problem"]])}
                    for e in exports],
        "tools": rows, "findings": sorted(findings, key=lambda f: (SEV_RANK[f["severity"]], f["order"])),
        "notes": sorted(set(notes)),
    }


def build_diff_report(findings: list[dict[str, Any]], old: Export, new: Export, stats: dict[str, int],
                      notes: list[str]) -> dict[str, Any]:
    return {
        "tool": TOOL, "version": VERSION, "command": "diff", "verdict": verdict_of(findings),
        "old": old.label, "new": new.label, "summary": {
            "old_tools": len([t for t in old.tools if not t["problem"]]),
            "new_tools": len([t for t in new.tools if not t["problem"]]),
            "added": stats["added"], "removed": stats["removed"], "changed": stats["changed"],
            "unchanged": stats["unchanged"],
            "findings": {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEV_RANK},
        },
        "findings": sorted(findings, key=lambda f: (SEV_RANK[f["severity"]], f["order"])),
        "notes": sorted(set(notes)),
    }


def render_text(report: dict[str, Any]) -> str:
    summary = report["summary"]
    counts = summary["findings"]
    lines: list[str] = []
    out = lines.append
    out(f"{TOOL} {report['version']}  {report['command']}  verdict: {report['verdict']}")
    if report["command"] == "audit":
        chars = summary["chars"]
        out(f"tools: {summary['tools']}  " + ", ".join(f"{k} {v}" for k, v in summary["by_source"].items())
            + f"  |  findings: {counts['CRITICAL']} critical, {counts['REVIEW']} review, {counts['INFO']} info")
        out(f"context weight: {chars['total']:,} characters (descriptions {chars['descriptions']:,}, schemas "
            f"{chars['schemas']:,}, output schemas {chars['output_schemas']:,}); {summary['annotated']} of "
            f"{summary['tools']} tools declare annotations, {summary['read_only']} claim read-only")
        out("sources:")
        for item in report["sources"]:
            out(f"  {item['kind']:<6} {item['label']}  ({item['format']}, {item['tools']} tools)")
        out("inventory:")
        for index, row in enumerate(report["tools"]):
            out(f"  [{index:02d}] {row['name']:<32} chars {row['chars']:>6,}  params {row['params']:<2} "
                f"annotations: {row['effect'][:36]:<36} fp {row['fingerprint'][:16]}" + ("  output schema" if row["output_schema"] else ""))
    else:
        out(f"old: {report['old']} ({summary['old_tools']} tools)  ->  new: {report['new']} ({summary['new_tools']} tools)")
        out(f"added {summary['added']}, removed {summary['removed']}, changed {summary['changed']}, "
            f"unchanged {summary['unchanged']}  |  findings: {counts['CRITICAL']} critical, "
            f"{counts['REVIEW']} review, {counts['INFO']} info")
    out("findings:")
    if not report["findings"]:
        out("  none")
    for finding in report["findings"]:
        out(f"  {finding['severity']:<8} {finding['code']} {finding['title']}")
        out(f"      where: {finding['where']}")
        out(f"      {finding['detail']}")
        for line in finding["evidence"]:
            out(f"      -> {line}")
    if report["notes"]:
        out("notes:")
        for note in report["notes"]:
            out(f"  {note}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description="The pre-flight charter of what a model is offered: audit a "
                                                          "saved tool export, or diff two exports of one server.")
    parser.add_argument("command", nargs="?", choices=("audit", "diff"))
    parser.add_argument("inputs", nargs="*", help="audit: tool exports; diff: the approved export then the new one")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("-f", "--format", choices=("text", "json"), default="text")
    parser.add_argument("--out", help="write the report here instead of stdout")
    parser.add_argument("--force", action="store_true", help="let --out overwrite an existing file")
    parser.add_argument("--max-tool-chars", type=non_negative, default=DEFAULT_MAX_TOOL_CHARS, help="INFO above this per tool (0 disables)")
    parser.add_argument("--max-total-chars", type=non_negative, default=DEFAULT_MAX_TOTAL_CHARS, help="INFO above this for the export (0 disables)")
    parser.add_argument("--max-desc-chars", type=non_negative, default=DEFAULT_MAX_DESC_CHARS, help="INFO above this per description (0 disables)")
    parser.add_argument("--max-tools", type=non_negative, default=DEFAULT_MAX_TOOLS, help="INFO above this many tools (0 disables)")
    parser.add_argument("--fail-on", choices=("critical", "review", "info"), default="review",
                        help="exit 1 at this severity or above (default: review)")
    return parser


def exit_for(verdict: str, fail_on: str) -> int:
    order = {"CLEAN": 3, "INFO": 2, "REVIEW": 1, "CRITICAL": 0}
    threshold = {"critical": 0, "review": 1, "info": 2}[fail_on]
    return EXIT_FINDINGS if verdict != "CLEAN" and order[verdict] <= threshold else EXIT_CLEAN


def emit(report: dict[str, Any], args: argparse.Namespace, read_paths: set[Path]) -> None:
    report = scrub(report)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else render_text(report)
    if not args.out:
        sys.stdout.write(text)
        return
    out = Path(args.out)
    try:
        resolved = out.resolve()
        alias = is_alias_of_input(out, read_paths)
        exists = out.exists()
        if exists:
            status = out.stat()
            if stat.S_ISFIFO(status.st_mode) or stat.S_ISDIR(status.st_mode):
                raise Refused(f"{out}: is a {'directory' if stat.S_ISDIR(status.st_mode) else 'FIFO'}, not a regular file")
    except Refused:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise Refused(f"{out}: cannot be written ({type(exc).__name__})")
    if resolved in read_paths or alias:
        raise Refused(f"{out}: is an input of this run and is not overwritten")
    if exists and not args.force:
        raise Refused(f"{out}: exists (pass --force to overwrite)")
    try:
        out.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise Refused(f"{out}: cannot write ({type(exc).__name__})")


def is_alias_of_input(out: Path, read_paths: set[Path]) -> bool:
    """True when `out` names the same file as one read in this run (a symlink or a hard link)."""
    if not out.exists():
        return False
    for path in read_paths:
        try:
            if os.path.samefile(out, path):
                return True
        except OSError:
            continue
    return False


def load_side(text: str, read_paths: set[Path]) -> Export:
    """Read and parse one input; the same file twice counts once."""
    path = Path(text)
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError, ValueError):
        raise Refused(f"{path}: cannot be resolved (a symlink loop or an unusable path)")
    if resolved in read_paths:
        raise Refused(f"{path}: given twice")
    read_paths.add(resolved)
    return parse_export(read_input(path), display_path(text))


def run(args: argparse.Namespace) -> int:
    read_paths: set[Path] = set()
    ctx = Ctx()
    limits = limits_of(args)
    notes: list[str] = []
    if args.command == "audit":
        if not args.inputs:
            raise Refused("audit needs at least one tool export")
        exports = [load_side(text, read_paths) for text in args.inputs]
        for export in exports:
            if export.kind == "census":
                raise Refused(f"{export.label}: is a census report (fingerprints only); audit the export it was made from")
        rows: list[dict[str, Any]] = []
        for export in exports:
            rows.extend(audit(export, limits, ctx))
        report = build_audit_report(rows, ctx.findings, exports, notes)
    else:
        if len(args.inputs) != 2:
            raise Refused("diff needs two inputs: the approved export, then the new one")
        try:
            same_file = Path(args.inputs[0]).resolve() == Path(args.inputs[1]).resolve()
        except (OSError, RuntimeError, ValueError):
            same_file = False
        if same_file:
            one = load_side(args.inputs[0], read_paths)
            report = build_diff_report([], one, one, {"added": 0, "removed": 0, "changed": 0,
                                                      "unchanged": len([t for t in one.tools if not t["problem"]])}, notes)
            emit(report, args, read_paths)
            return EXIT_CLEAN
        old, new = (load_side(text, read_paths) for text in args.inputs)
        if new.kind == "census":
            raise Refused(f"{new.label}: is a census report (fingerprints only) and cannot be the new side; "
                          f"swap the arguments: the approved export or census first, then what the server serves now")
        stats = diff_exports(old, new, ctx)
        if old.kind == "census":
            notes.append("a census report carries fingerprints only: run diff on the two exports for field-level detail")
            if old.census_format != CENSUS_FORMAT:
                notes.append("the census was written in another fingerprint format (or by another version of this tool): "
                              "every fingerprint differs; write the census again with this version")
            elif old.version != VERSION:
                notes.append(f"the census was written by {TOOL} {old.version}; its fingerprints are compared as recorded")
        notes.append("run `audit` on the new export for the full rule set on every tool")
        report = build_diff_report(ctx.findings, old, new, stats, notes)
    emit(report, args, read_paths)
    return exit_for(report["verdict"], args.fail_on)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version or args.command is None and not args.inputs:
        if args.version:
            sys.stdout.write(f"{TOOL} {VERSION}\n")
            return EXIT_CLEAN
        parser.print_usage(sys.stderr)
        return EXIT_USAGE
    if args.command is None:
        parser.error("choose audit or diff")
    try:
        return run(args)
    except Refused as exc:
        sys.stderr.write(f"{TOOL}: refused: {sanitize(str(exc))}\n")
        return EXIT_USAGE
    except RecursionError:
        sys.stderr.write(f"{TOOL}: internal error: recursion limit\n")
        return EXIT_INTERNAL
    except Exception as exc:  # noqa: BLE001 - an internal error is never a clean report
        sys.stderr.write(f"{TOOL}: internal error: {type(exc).__name__}: {sanitize(str(exc))}\n")
        return EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(main())
