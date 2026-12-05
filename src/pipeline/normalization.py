"""Text normalization against obfuscation: homoglyphs, spacing, and spelled-out digits."""

from __future__ import annotations

import re
import unicodedata

# Cyrillic/Greek/confusable homoglyphs mapped to ASCII equivalents
_CONFUSABLE_MAP: dict[int, str] = str.maketrans(
    {
        "А": "A",
        "В": "B",
        "С": "C",
        "Е": "E",
        "Н": "H",
        "І": "I",
        "Ј": "J",
        "К": "K",
        "М": "M",
        "О": "O",
        "Р": "P",
        "Ѕ": "S",
        "Т": "T",
        "Х": "X",
        "Ү": "Y",
        "а": "a",
        "в": "b",
        "с": "c",
        "е": "e",
        "н": "h",
        "і": "i",
        "ј": "j",
        "к": "k",
        "м": "m",
        "о": "o",
        "р": "p",
        "ѕ": "s",
        "т": "t",
        "х": "x",
        "у": "y",
        "Ο": "O",
        "ο": "o",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ρ": "P",
        "Τ": "T",
        "Χ": "X",
        "０": "0",
        "１": "1",
        "２": "2",
        "３": "3",
        "４": "4",
        "５": "5",
        "６": "6",
        "７": "7",
        "８": "8",
        "９": "9",
    }
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")

_DIGIT_WORD_MAP: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "shunya": "0",
    "one": "1",
    "ek": "1",
    "two": "2",
    "do": "2",
    "three": "3",
    "teen": "3",
    "four": "4",
    "chaar": "4",
    "char": "4",
    "five": "5",
    "paanch": "5",
    "panch": "5",
    "six": "6",
    "chhah": "6",
    "cheh": "6",
    "seven": "7",
    "saat": "7",
    "eight": "8",
    "aath": "8",
    "nine": "9",
    "nau": "9",
}

_DIGIT_WORDS_PATTERN = re.compile(
    r"\b(" + "|".join(_DIGIT_WORD_MAP.keys()) + r")\b",
    flags=re.IGNORECASE,
)


def normalize_text(text: str) -> str:
    """Apply NFKC normalization, zero-width stripping, and confusable homoglyph folding."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    nfkc = unicodedata.normalize("NFKC", cleaned)
    return nfkc.translate(_CONFUSABLE_MAP)


def extract_spelled_digit_sequences(text: str, min_len: int = 8) -> list[str]:
    """Extract contiguous digit strings formed by spelled-out digit words (and mixed digits)."""
    normalized = normalize_text(text).lower()
    tokens = re.findall(r"[a-z0-9]+", normalized)
    sequences: list[str] = []
    current: list[str] = []

    for tok in tokens:
        if tok in _DIGIT_WORD_MAP:
            current.append(_DIGIT_WORD_MAP[tok])
        elif tok.isdigit():
            current.append(tok)
        else:
            if current:
                joined = "".join(current)
                if len(joined) >= min_len:
                    sequences.append(joined)
                current = []
    if current:
        joined = "".join(current)
        if len(joined) >= min_len:
            sequences.append(joined)
    return sequences


def extract_spelled_pan_sequences(text: str) -> list[str]:
    """Extract PAN-shaped sequences where the four digits may be spoken as words."""
    normalized = normalize_text(text)
    matches = list(re.finditer(r"[A-Za-z]+|\d+", normalized))
    sequences: list[str] = []

    def separated(left: re.Match[str], right: re.Match[str]) -> bool:
        return bool(re.fullmatch(r"[\s-]+", normalized[left.end() : right.start()]))

    for start, first in enumerate(matches):
        prefix = ""
        digit_start = start + 1
        token = first.group(0)
        if len(token) == 5 and token.isupper():
            prefix = token
        elif (
            len(matches) >= start + 5
            and all(len(matches[idx].group(0)) == 1 and matches[idx].group(0).isupper()
                    for idx in range(start, start + 5))
            and all(separated(matches[idx], matches[idx + 1]) for idx in range(start, start + 4))
        ):
            prefix = "".join(matches[idx].group(0) for idx in range(start, start + 5))
            digit_start = start + 5
        else:
            continue

        digits = ""
        idx = digit_start
        previous = matches[digit_start - 1]
        while idx < len(matches) and len(digits) < 4 and separated(previous, matches[idx]):
            part = matches[idx].group(0)
            digit_value = _DIGIT_WORD_MAP.get(part.casefold())
            if digit_value is None and part.isdigit():
                digit_value = part
            if digit_value is None or len(digits) + len(digit_value) > 4:
                break
            digits += digit_value
            previous = matches[idx]
            idx += 1

        if (
            len(digits) == 4
            and idx < len(matches)
            and separated(previous, matches[idx])
            and len(matches[idx].group(0)) == 1
            and matches[idx].group(0).isupper()
        ):
            candidate = prefix + digits + matches[idx].group(0)
            if re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", candidate):
                sequences.append(candidate)

    return sequences
