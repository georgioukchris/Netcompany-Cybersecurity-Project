"""Text normalisation against evasion: invisible characters dropped, full-width and accented
forms folded, look-alike letters mapped (Latin / Greek skeletons). Every normalised character keeps the
index of its original, so redaction always applies to the original text."""
from __future__ import annotations

import unicodedata


ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u180e"}
# Unicode categories that never carry visible text: format characters (zero-width,
# bidi controls, invisible separators, soft hyphen, tags), combining marks (accents,
# combining grapheme joiner, variation selectors) and enclosing marks. They are removed
# from every detection view; the index map still points at the ORIGINAL text.
DROP_CATEGORIES = {"Cf", "Mn", "Me"}
# Characters that are only "noise" between letters/digits and therefore signal
# deliberate obfuscation when they appear INSIDE a word or number (soft hyphen is
# excluded: it is common in text copied from web pages).
OBFUSCATION_IGNORE = {"\u00ad"}
LINE_BREAKS = {"\u2028", "\u2029", "\u0085", "\r", "\x0b", "\x0c"}

# Look-alike letters folded to ASCII for the "latin" view (secrets, e-mails, IBANs).
CONFUSABLES_TO_LATIN = {
    # Cyrillic
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j", "\u0501": "d", "\u04bb": "h", "\u04cf": "l",
    "\u051b": "q", "\u051d": "w", "\u0261": "g", "\u04af": "y", "\u0475": "v",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X", "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u04ae": "Y", "\u051a": "Q", "\u051c": "W",
    # Greek
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X", "\u03bf": "o", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03c1": "p", "\u03c5": "u", "\u03b1": "a", "\u03c4": "t",
    # normalise() folds Cyrillic е / х to Greek ε / χ, so these must fold back here
    "\u03b5": "e", "\u03c7": "x",
    # Armenian / Latin extensions / symbols often used as look-alikes
    "\u0555": "O", "\u0585": "o", "\u054d": "U", "\u057d": "u", "\u0131": "i", "\u0237": "j", "\u2113": "l", "\u2215": "/", "\u2044": "/",
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-", "\uff3f": "_",
}

# Cyrillic / Armenian look-alikes folded to the Greek letter they imitate.
# Used for the "cased" text that ID / name patterns run on.
CONFUSABLES_TO_GREEK = {
    "А": "Α", "В": "Β", "Е": "Ε", "К": "Κ", "М": "Μ", "Н": "Η", "О": "Ο",
    "Р": "Ρ", "С": "Σ", "Т": "Τ", "Х": "Χ", "а": "α", "е": "ε", "о": "ο",
    "р": "ρ", "х": "χ", "у": "υ", "к": "κ", "Ա": "Α", "ա": "α", "Օ": "Ο",
    "օ": "ο", "Ս": "Σ", "Տ": "Τ",
}

# Skeleton used only for keyword matching: lower-case, Latin look-alikes
# folded onto Greek so "Diagnosis"/"διάγνωση" style keywords and mixed-script
# spellings such as "Αλλεpγία" (Latin p) still match.
LATIN_TO_GREEK_SKELETON = {
    "a": "α", "b": "β", "e": "ε", "i": "ι", "k": "κ", "n": "η", "o": "ο",
    "p": "ρ", "t": "τ", "u": "υ", "v": "ν", "x": "χ", "y": "γ", "z": "ζ",
    "h": "η", "m": "μ", "ς": "σ",
}


def _invisible(ch: str) -> bool:
    return ch in ZERO_WIDTH or unicodedata.category(ch) in DROP_CATEGORIES


def _fold_char(ch: str) -> str:
    """Return a single normalised character ('' to drop it)."""
    if ch in LINE_BREAKS:
        return "\n" if ch != "\r" else ""
    if ch == "\t":
        return " "
    if _invisible(ch):
        return ""
    if unicodedata.category(ch) == "Cc" and ch != "\n":
        return ""
    if unicodedata.category(ch) == "Zs":          # NBSP, thin space, ideographic space ...
        return " "
    ch = CONFUSABLES_TO_GREEK.get(ch, ch)
    decomposed = unicodedata.normalize("NFKD", ch)
    base = "".join(c for c in decomposed if not unicodedata.combining(c)
                   and unicodedata.category(c) not in DROP_CATEGORIES)
    if not base:
        return ""
    # NFKD can expand (e.g. ligatures); keep length 1 so indexes stay aligned.
    return base[0]


def count_obfuscation(text: str) -> int:
    """Invisible characters placed INSIDE a word or number (between two letters/digits)."""
    count, prev_alnum, pending = 0, False, 0
    for ch in text:
        if ch.isalnum():
            if prev_alnum and pending:
                count += pending
            prev_alnum, pending = True, 0
        elif _invisible(ch) and ch not in OBFUSCATION_IGNORE:
            pending += 1
        else:
            prev_alnum, pending = False, 0
    return count


def latin_view(cased: str) -> str:
    """Same length as `cased`; look-alike letters folded to ASCII (for secrets / e-mails)."""
    return "".join(CONFUSABLES_TO_LATIN.get(c, c) for c in cased)


def normalise(text: str) -> tuple[str, str, list[int]]:
    """
    Returns (cased, skeleton, index_map) where cased/skeleton have equal length
    and index_map[i] is the index in the original text of normalised char i.
    """
    cased_chars, index_map = [], []
    for i, ch in enumerate(text):
        folded = _fold_char(ch)
        if folded:
            cased_chars.append(folded)
            index_map.append(i)
    cased = "".join(cased_chars)
    skeleton = "".join(LATIN_TO_GREEK_SKELETON.get(c, c) for c in cased.lower())
    if len(skeleton) != len(cased):  # extremely defensive; lower() can expand
        skeleton = "".join(LATIN_TO_GREEK_SKELETON.get(c.lower()[:1] or c, c.lower()[:1] or c)
                           for c in cased)
    return cased, skeleton, index_map


def skel(word: str) -> str:
    """Skeleton form of a keyword (same transform as the text)."""
    return normalise(word)[1]
