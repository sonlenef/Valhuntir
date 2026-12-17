"""The passphrase rule, applied wherever a passphrase is set.

At least 8 code points (after UTF-8 decoding and Unicode NFC normalization) and
at most 256, with no arbitrary character-class composition rules. 15 or more is
recommended and printed at every point that sets one. Commonly used passphrases
and single-character repeats or sequential runs are refused outright; a
passphrase built mostly from the examiner's name or product words is accepted
with a warning naming the reason.
"""

from __future__ import annotations

import re
import unicodedata

MIN_LENGTH = 8
MAX_LENGTH = 256
RECOMMENDED = 15

RECOMMENDATION = (
    "At least 8 characters; 15 or more recommended, for example four or more "
    "unrelated words. The longer it is, the harder it is to guess from the files "
    "on this machine."
)

_PRODUCT_WORDS = frozenset({"vhir", "valhuntir", "sift"})

# Commonly used weak passphrases (8+ characters), matched ignoring case and
# refused outright.
_COMMON = frozenset(
    {
        "password",
        "password1",
        "password12",
        "password123",
        "password1234",
        "password12345",
        "password123456",
        "password1234567",
        "password12345678",
        "password123456789",
        "passwordpassword",
        "passphrase",
        "passphrase123",
        "12345678",
        "123456789",
        "1234567890",
        "123456789012345",
        "1234567890123456",
        "qwertyui",
        "qwertyuiop",
        "qwerty123",
        "qwertyuiopasdfgh",
        "qwertyuiopasdfghjkl",
        "1q2w3e4r5t6y7u8i",
        "correcthorsebatterystaple",
        "correct horse battery staple",
        "letmein1",
        "letmeinletmein1",
        "welcome1",
        "welcome12345678",
        "admin123",
        "administrator123",
        "changeme",
        "changemechangeme",
        "iloveyou",
        "iloveyouiloveyou",
        "trustno1",
    }
)


def _run(text: str) -> bool:
    """One character repeated, or an ascending or descending run, end to end."""
    if len(set(text)) == 1:
        return True
    steps = {ord(b) - ord(a) for a, b in zip(text, text[1:], strict=False)}
    return steps in ({1}, {-1})


def check(passphrase: str, examiner: str = "") -> tuple[str | None, list[str]]:
    """`(error, warnings)`: an error when the NFC-normalized passphrase length
    is outside 8-256 code points, or when it is a common weak passphrase or a
    repeated/sequential character run (the passphrase is refused); otherwise
    warnings recommending a stronger choice (the passphrase is accepted)."""
    pw = unicodedata.normalize("NFC", passphrase)
    n = len(pw)
    if n < MIN_LENGTH:
        return (
            f"Passphrase must be at least {MIN_LENGTH} characters (yours is {n}).",
            [],
        )
    if n > MAX_LENGTH:
        return f"Passphrase must be at most {MAX_LENGTH} characters (yours is {n}).", []
    if pw.lower() in _COMMON:
        return "Passphrase refused: it's a commonly used passphrase.", []
    if _run(pw):
        return (
            "Passphrase refused: it's one character repeated, or a run of characters.",
            [],
        )
    warnings: list[str] = []
    if n < RECOMMENDED:
        warnings.append(
            f"Your passphrase is {n} characters; {RECOMMENDED} or more is recommended."
        )
    context = set(_PRODUCT_WORDS)
    if len(examiner) >= 3:
        context.add(examiner.lower())
    tokens = [t for t in re.split(r"\W+", pw) if t]
    rest = [t for t in tokens if t.lower() not in context]
    if len(rest) < len(tokens) and len("".join(rest)) < RECOMMENDED:
        warnings.append(
            "Most of it is your name or product words (vhir, valhuntir, sift)."
        )
    return None, warnings
