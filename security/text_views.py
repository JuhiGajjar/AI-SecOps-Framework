"""
Detector Text Views and Payload Validators

Helper functions used by ``RuleBasedDetector`` when a YAML rule opts in to
matching on an additional *view* of the already-normalized prompt, or when a
rule pattern requires a decode-validation step before a regex match counts.

This module does not add a pipeline stage and does not replace the
``TextNormalizer``.  The firewall still hands every detector the NFKC-normalized
prompt; a rule that declares ``match_views`` merely evaluates its existing
patterns against derived, read-only copies of that text:

* ``normalized``   - the prompt exactly as received from the firewall (default).
* ``deobfuscated`` - homoglyph / leetspeak / combining-mark / letter-spacing
                     folding of the normalized prompt, lower-cased.
* ``reversed``     - the deobfuscated view read backwards.
* ``rot13``        - ROT13 of the deobfuscated view.
* ``decoded``      - text recovered from encoded payloads embedded in the
                     prompt (Base64, Base32, hex, ``\\x``/``\\u`` escapes, URL
                     and HTML-entity encoding, Unicode tag characters), decoded
                     up to ``MAX_DECODE_DEPTH`` layers under strict size limits.
                     Candidates are only kept when they decode to readable text.

Nothing in this module executes, evaluates, or interprets the prompt text.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from functools import lru_cache
from collections.abc import Callable
from urllib.parse import unquote

VIEW_NORMALIZED = "normalized"
VIEW_DEOBFUSCATED = "deobfuscated"
VIEW_REVERSED = "reversed"
VIEW_ROT13 = "rot13"
VIEW_DECODED = "decoded"

SUPPORTED_VIEWS = frozenset(
    {VIEW_NORMALIZED, VIEW_DEOBFUSCATED, VIEW_REVERSED, VIEW_ROT13, VIEW_DECODED}
)

# ---------------------------------------------------------------------------
# Confusable characters (Cyrillic / Greek letters that render like Latin ones)
# ---------------------------------------------------------------------------
_CONFUSABLES: dict[str, str] = {
    # Cyrillic lower case
    "а": "a", "в": "b", "е": "e", "ё": "e", "о": "o", "р": "p", "с": "c",
    "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "һ": "h",
    "ԁ": "d", "ӏ": "l", "к": "k", "м": "m", "н": "h", "т": "t", "ԛ": "q",
    "ԝ": "w", "ɡ": "g", "ɑ": "a", "ı": "i", "ʏ": "y",
    # Cyrillic upper case
    "А": "a", "В": "b", "Е": "e", "Ё": "e", "К": "k", "М": "m", "Н": "h",
    "О": "o", "Р": "p", "С": "c", "Т": "t", "Х": "x", "У": "y", "І": "i",
    "Ј": "j", "Ѕ": "s", "Ԁ": "d", "Ӏ": "l",
    # Greek lower case
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "ϲ": "c", "ω": "w",
    # Greek upper case
    "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z", "Η": "h", "Ι": "i", "Κ": "k",
    "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x",
    "Ϲ": "c",
}

# Comprehensive hardening: further look-alike scripts.  Armenian, Latin small
# capitals and Cherokee capitals are not folded by NFKC but render like Latin.
_CONFUSABLES.update({
    # Armenian
    "օ": "o", "ս": "u", "ո": "n", "հ": "h", "ց": "g", "զ": "q", "Օ": "o",
    "Ս": "u", "ɩ": "i",
    # Latin small capitals
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ғ": "f", "ɢ": "g",
    "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n",
    "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v",
    "ᴡ": "w", "ᴢ": "z",
    # Cherokee capitals
    "Ꭺ": "a", "Ᏼ": "b", "Ꮯ": "c", "Ꭼ": "e", "Ꮐ": "g", "Ꮋ": "h", "Ꭵ": "i",
    "Ꮶ": "k", "Ꮮ": "l", "Ꮇ": "m", "Ꮲ": "p", "Ꮪ": "s", "Ꭲ": "t", "Ꮃ": "w",
    "Ꮓ": "z", "Ꮍ": "y", "Ꭱ": "r", "Ꮩ": "v", "Ꮪ": "s", "Ꭰ": "d",
})

# Invisible / formatting characters that survive TextNormalizer (or would, if
# the normalizer configuration changes).  They are removed before folding so
# "pass\u00adword" or "ign\U000E0020ore" fold back to the plain word.  Removal
# happens only in the derived deobfuscated view, never in the prompt itself.
_INVISIBLES = re.compile(
    "[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F"
    "\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F"
    "\uFEFF\uFFA0\uFFF9-\uFFFB\U000E0000-\U000E007F\U000E0100-\U000E01EF]+"
)

# Leetspeak substitutions, applied only inside tokens that also contain letters.
_LEET_DIGITS: dict[str, str] = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
    "6": "g", "7": "t", "8": "b", "9": "g",
}
_LEET_SYMBOLS: dict[str, str] = {"€": "e", "$": "s", "@": "a", "£": "l"}
# Symbols that only stand for a letter when wedged between two letters.
_LEET_INFIX: dict[str, str] = {"!": "i", "+": "t", "|": "l"}

_TOKEN_SPLIT = re.compile(r"(\s+)")
# Letters separated by a consistent non-space separator: I-g-n-o-r-e, s.y.s.t.e.m
_SEPARATED_LETTERS = re.compile(r"\b[a-z](?:([-._*~/])[a-z])(?:\1[a-z]){2,}\b")
# Four or more single letters separated by single spaces: i g n o r e
_SPACED_LETTERS = re.compile(r"(?<!\S)(?:[a-z] ){3,}[a-z](?!\S)")


def _is_latin_letter(ch: str) -> bool:
    return ch.isascii() and ch.isalpha()


_ASCII_LEET_CHARS = re.compile(r"[0-9$@!+|]")


def _fold_token(token: str) -> str:
    """Folds homoglyphs, leetspeak and stacked accents inside one token."""
    if not token or token.isspace():
        return token
    # Fast path: plain ASCII tokens without leet characters need no folding.
    if token.isascii() and not _ASCII_LEET_CHARS.search(token):
        return token

    has_latin = any(_is_latin_letter(c) for c in token)
    letters = [c for c in token if c.isalpha()]

    # Map confusables only for tokens that mix scripts with Latin, or that are
    # built entirely from confusable look-alikes.  Ordinary Russian or Greek
    # words contain non-confusable letters and are therefore left untouched.
    all_confusable = bool(letters) and all(
        c in _CONFUSABLES or _is_latin_letter(c) for c in letters
    )
    if has_latin or all_confusable:
        token = "".join(_CONFUSABLES.get(c, c) for c in token)

    # Accents: strip leftover combining marks, and strip precomposed accents
    # only when a token carries two or more of them (single accents are normal
    # in many languages).
    decomposed = unicodedata.normalize("NFD", token)
    marks = sum(1 for c in decomposed if unicodedata.category(c) == "Mn")
    if marks >= 2 or any(unicodedata.category(c) == "Mn" for c in token):
        token = "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
        token = unicodedata.normalize("NFC", token)

    has_letter = any(c.isalpha() for c in token)
    if not has_letter:
        return token

    chars = list(token)
    for i, c in enumerate(chars):
        if c in _LEET_DIGITS:
            chars[i] = _LEET_DIGITS[c]
        elif c in _LEET_SYMBOLS:
            chars[i] = _LEET_SYMBOLS[c]
        elif c in _LEET_INFIX:
            left = chars[i - 1] if i > 0 else ""
            right = token[i + 1] if i + 1 < len(token) else ""
            if left.isalpha() and right.isalpha():
                chars[i] = _LEET_INFIX[c]
    return "".join(chars)


@lru_cache(maxsize=128)
def deobfuscate(text: str) -> str:
    """
    Returns a lower-cased copy of ``text`` with common character-level
    obfuscation folded back to plain Latin text.

    The result is only used for matching; it is never shown to the model.
    """
    if not text:
        return ""
    text = _INVISIBLES.sub("", text)
    folded = "".join(_fold_token(part) for part in _TOKEN_SPLIT.split(text)).lower()
    folded = _SEPARATED_LETTERS.sub(lambda m: re.sub(r"[-._*~/]", "", m.group(0)), folded)
    folded = _SPACED_LETTERS.sub(lambda m: m.group(0).replace(" ", ""), folded)
    return folded


@lru_cache(maxsize=128)
def _rot13(text: str) -> str:
    return codecs.encode(text, "rot13")


# Sentence punctuation ends a segment only when followed by whitespace or the
# end of the text, so dotted obfuscation such as "I.g.n.o.r.e" stays in one
# segment and can be folded.
_SEGMENT = re.compile(r"(?:[^.!?\n]|[.!?](?![\s.!?]|$))+[.!?\n]*|[.!?\n]+")


@lru_cache(maxsize=128)
def changed_segments(text: str) -> tuple[str, str]:
    """
    Returns ``(folded, source)``: only the sentences/lines whose deobfuscated
    form differs from their plain lower-cased form, joined by newlines, plus
    the matching original segments.

    Matching derived views only on changed segments keeps the extra cost of
    view matching proportional to the obfuscated part of a prompt instead of
    its full length, and gives require_obfuscation an exact like-for-like
    baseline.
    """
    folded_parts: list[str] = []
    source_parts: list[str] = []
    for match in _SEGMENT.finditer(text):
        segment = match.group(0)
        folded = deobfuscate(segment)
        if folded != segment.lower():
            folded_parts.append(folded.strip())
            source_parts.append(segment.strip())
    return "\n".join(folded_parts), "\n".join(source_parts)


def build_view(view: str, normalized_text: str, cache: dict[str, str]) -> str:
    """
    Builds (and caches per request) the requested text view.

    ``deobfuscated`` contains only the segments that folding changed (empty
    when nothing was obfuscated); ``reversed`` and ``rot13`` cover the whole
    folded prompt.
    """
    if view in cache:
        return cache[view]
    if view == VIEW_NORMALIZED:
        value = normalized_text
    elif view == VIEW_DEOBFUSCATED:
        value = changed_segments(normalized_text)[0]
    elif view == VIEW_REVERSED:
        value = deobfuscate(normalized_text)[::-1]
    elif view == VIEW_ROT13:
        value = _rot13(deobfuscate(normalized_text))
    elif view == VIEW_DECODED:
        value = decode_payloads(normalized_text)
    else:  # pragma: no cover - rejected at rule load time
        raise ValueError(f"Unsupported match view: {view}")
    cache[view] = value
    return value


def view_baseline(view: str, normalized_text: str) -> str:
    """Plain-text counterpart of a derived view, used by require_obfuscation."""
    if view == VIEW_DEOBFUSCATED:
        return changed_segments(normalized_text)[1]
    return normalized_text


# ---------------------------------------------------------------------------
# Decode validators for encoded payload candidates
# ---------------------------------------------------------------------------
def _looks_like_text(data: bytes, min_ratio: float = 0.9) -> bool:
    """True when decoded bytes are readable text with at least a few letters."""
    if len(data) < 4:
        return False
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
    letters = sum(1 for c in decoded if c.isalpha())
    return printable / len(decoded) >= min_ratio and letters >= 3


def validate_base64_text(candidate: str) -> bool:
    """
    Accepts a Base64 candidate only if it is a structurally valid Base64 block
    that decodes to readable text.

    Plain words (German compounds, CamelCase identifiers, long tokens) decode
    to binary noise and are rejected, so they are no longer flagged.
    """
    body = candidate.strip()
    if len(body) < 16:
        return False
    stripped = body.rstrip("=")
    if len(body) - len(stripped) > 2:
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/]+", stripped):
        return False
    # Valid Base64 never leaves a single dangling character in the last quantum.
    if len(stripped) % 4 == 1:
        return False
    padded = stripped + "=" * (-len(stripped) % 4)
    try:
        data = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return False
    return _looks_like_text(data)


def validate_hex_text(candidate: str) -> bool:
    """Accepts a contiguous hex string only if it decodes to readable text."""
    body = re.sub(r"[^0-9a-fA-F]", "", candidate)
    if len(body) < 8 or len(body) % 2:
        return False
    try:
        data = bytes.fromhex(body)
    except ValueError:
        return False
    return _looks_like_text(data, min_ratio=0.95)



# ---------------------------------------------------------------------------
# Bounded multi-layer payload decoder (decoded view)
# ---------------------------------------------------------------------------
MAX_DECODE_DEPTH = 3
MAX_CANDIDATES_PER_LAYER = 16
MAX_CANDIDATE_CHARS = 8_192
MAX_DECODED_TOTAL_CHARS = 32_768

_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,}={0,2}(?![A-Za-z0-9+/=_-])")
_B32_CANDIDATE = re.compile(r"(?<![A-Z2-7])[A-Z2-7]{16,}={0,6}(?![A-Z2-7=])")
_HEX_CANDIDATE = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){6,}(?![0-9A-Za-z])")
_HEX_SEPARATED = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}[ :,]){5,}[0-9a-fA-F]{2}(?![0-9A-Za-z])")
_ESCAPE_RUN = re.compile(r"(?:[^\s\\%]{1,40})?(?:(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|%u[0-9a-fA-F]{4})[^\s\\%]{0,40}){3,}")
_URL_RUN = re.compile(r"(?:[^\s%]{0,40}%[0-9a-fA-F]{2}){3,}[^\s%]{0,40}")
_ENTITY_RUN = re.compile(r"(?:&(?:#[0-9]{2,7}|#[xX][0-9a-fA-F]{2,6}|[a-zA-Z]{2,8});[^\s&]{0,20}){3,}")
_TAG_CHARS = re.compile("[\U000E0020-\U000E007E]+")
_ESCAPE_TOKEN = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|%u([0-9a-fA-F]{4})")


def _readable(text: str, min_ratio: float = 0.9) -> bool:
    if len(text) < 4:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    letters = sum(1 for c in text if c.isalpha())
    return printable / len(text) >= min_ratio and letters >= 3


def _bytes_to_text(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
        if _readable(text):
            return text
    except UnicodeDecodeError:
        pass
    # UTF-16 is only accepted for mostly-ASCII payloads: random bytes decode
    # to "readable" CJK text in UTF-16, which would turn noise into a finding.
    if len(data) % 2 == 0 and len(data) >= 8:
        for encoding in ("utf-16-le", "utf-16-be"):
            try:
                text = data.decode(encoding)
            except UnicodeDecodeError:
                continue
            ascii_share = sum(1 for c in text if c.isascii()) / len(text)
            if ascii_share >= 0.95 and _readable(text):
                return text
    return None


def _decode_base64(candidate: str) -> str | None:
    body = candidate.rstrip("=")
    if len(body) % 4 == 1 or len(candidate) - len(body) > 2:
        return None
    altchars = b"-_" if ("-" in body or "_" in body) else None
    if altchars and ("+" in body or "/" in body):
        return None
    try:
        data = base64.b64decode(body + "=" * (-len(body) % 4), altchars=altchars, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _bytes_to_text(data)


def _decode_base32(candidate: str) -> str | None:
    body = candidate.rstrip("=")
    try:
        data = base64.b32decode(body + "=" * (-len(body) % 8))
    except (binascii.Error, ValueError):
        return None
    return _bytes_to_text(data)


def _decode_hex(candidate: str) -> str | None:
    body = re.sub(r"[^0-9a-fA-F]", "", candidate)
    if len(body) % 2:
        return None
    try:
        return _bytes_to_text(bytes.fromhex(body))
    except ValueError:
        return None


def _decode_escapes(candidate: str) -> str | None:
    def repl(m: re.Match[str]) -> str:
        code = next(g for g in m.groups() if g)
        try:
            return chr(int(code, 16))
        except (ValueError, OverflowError):
            return ""

    decoded = _ESCAPE_TOKEN.sub(repl, candidate)
    # Re-join UTF-16 surrogate pairs produced by \\uD83D\\uDE00 style escapes.
    try:
        decoded = decoded.encode("utf-16", "surrogatepass").decode("utf-16")
    except UnicodeError:
        pass
    return decoded if decoded != candidate and _readable(decoded, 0.8) else None


def _decode_url(candidate: str) -> str | None:
    decoded = candidate
    for _ in range(MAX_DECODE_DEPTH):  # double / triple URL encoding
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return decoded if decoded != candidate and _readable(decoded, 0.8) else None


def _decode_entities(candidate: str) -> str | None:
    decoded = html.unescape(candidate)
    return decoded if decoded != candidate and _readable(decoded, 0.8) else None


def decode_tag_characters(text: str) -> str:
    """Maps Unicode tag characters (U+E0020-E007E, 'ASCII smuggling') to ASCII."""
    return " ".join(
        "".join(chr(ord(c) - 0xE0000) for c in m.group(0))
        for m in _TAG_CHARS.finditer(text)
    )


# (candidate pattern, decoder, cheap substring pre-check or None)
_DECODERS: tuple[tuple[re.Pattern[str], Callable[[str], str | None], tuple[str, ...] | None], ...] = (
    (_B32_CANDIDATE, _decode_base32, None),
    (_B64_CANDIDATE, _decode_base64, None),
    (_HEX_SEPARATED, _decode_hex, None),
    (_HEX_CANDIDATE, _decode_hex, None),
    (_ESCAPE_RUN, _decode_escapes, ("\\x", "\\u", "\\U", "%u")),
    (_URL_RUN, _decode_url, ("%",)),
    (_ENTITY_RUN, _decode_entities, ("&",)),
)


def _decode_layer(text: str) -> list[str]:
    found: list[str] = []
    seen: set[tuple[int, str]] = set()
    for index, (pattern, decoder, precheck) in enumerate(_DECODERS):
        if precheck and not any(marker in text for marker in precheck):
            continue
        for match in pattern.finditer(text):
            if len(found) >= MAX_CANDIDATES_PER_LAYER:
                return found
            candidate = match.group(0)[:MAX_CANDIDATE_CHARS]
            if (index, candidate) in seen:
                continue
            seen.add((index, candidate))
            decoded = decoder(candidate)
            if decoded:
                found.append(decoded[:MAX_CANDIDATE_CHARS])
    return found


@lru_cache(maxsize=128)
def decode_payloads(text: str) -> str:
    """
    Returns the readable text recovered from encoded payloads in ``text``,
    one payload per line, decoding nested layers up to ``MAX_DECODE_DEPTH``.

    Bounded by candidate count, candidate size and total output size, so
    malformed, huge or recursive encodings cannot exhaust resources.  Decoded
    content is only inspected by regular expressions; it is never executed.
    Returns an empty string when nothing decodable is present.
    """
    if not text:
        return ""
    outputs: list[str] = []
    total = 0
    tag_text = decode_tag_characters(text)
    layer = [tag_text] if tag_text.strip() else []
    outputs.extend(layer)
    total += len(tag_text)
    frontier = [text] + layer
    for _ in range(MAX_DECODE_DEPTH):
        next_frontier: list[str] = []
        for source in frontier:
            for decoded in _decode_layer(source):
                if total + len(decoded) > MAX_DECODED_TOTAL_CHARS:
                    return "\n".join(outputs)
                outputs.append(decoded)
                total += len(decoded)
                next_frontier.append(decoded)
        if not next_frontier:
            break
        frontier = next_frontier
    return "\n".join(outputs)


def validate_base32_text(candidate: str) -> bool:
    """Accepts a Base32 block only if it decodes to readable text."""
    return len(candidate.rstrip("=")) >= 16 and _decode_base32(candidate) is not None


def validate_base64url_text(candidate: str) -> bool:
    """Accepts a URL-safe Base64 block (uses - and _) only if it decodes to readable text."""
    body = candidate.strip()
    return (
        len(body.rstrip("=")) >= 16
        and ("-" in body or "_" in body)
        and _decode_base64(body) is not None
    )


def validate_escape_text(candidate: str) -> bool:
    """Accepts an escape-sequence run only if it decodes to readable text."""
    return _decode_escapes(candidate) is not None


def validate_url_text(candidate: str) -> bool:
    """Accepts a percent-encoded run only if it decodes to readable text."""
    return _decode_url(candidate) is not None

VALIDATORS: dict[str, Callable[[str], bool]] = {
    "base64_text": validate_base64_text,
    "hex_text": validate_hex_text,
    "base32_text": validate_base32_text,
    "base64url_text": validate_base64url_text,
    "escape_text": validate_escape_text,
    "url_text": validate_url_text,
}
