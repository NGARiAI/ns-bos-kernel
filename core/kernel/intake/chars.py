"""The character detector: invisible Unicode characters that hide text.

scan(text) returns the text with every flagged character removed and the
count of them per rule. The counts are all it reports: never a character,
a position or any of the text around one. It takes time in proportion to
the length of the text, and stops with ScanTimeout at a deadline.

| Rule | Characters | Passes |
|------|------------|--------|
| tag_chars | U+E0000 to U+E007F | The three RGI subdivision flags (Unicode TR51): U+1F3F4, gbeng, gbsct or gbwls in tag letters, U+E007F |
| zero_width | U+200B to U+200D, U+2060 to U+2064, U+FEFF | One U+200D between two emoji; one U+200C or U+200D between two letters or marks of Arabic or an Indic script |
| bidi_control | U+202A to U+202E, U+2066 to U+2069 | Embeddings and isolates on a line that has right-to-left letters, where every one opened is closed in order, nested no deeper than MAX_BIDI_DEPTH, and the line has no override (U+202D, U+202E) |
| invisible_format | INVISIBLE_FORMAT below | One U+200E or U+200F alone on a line with right-to-left letters; U+FE0E or U+FE0F after one of VS_BASES, or U+FE0F between 0 to 9, # or * and U+20E3 |
| mark_run | Combining marks past MAX_MARK_RUN in a row | Shorter runs |
| private_use | Private use (Co) and unassigned (Cn) code points not named above | Nothing |

A run of two or more zero-width characters is flagged whole, and so is a
run of U+200E and U+200F. On a line whose bidi controls do not pass, all
of them are flagged; an override is never let through. A right-to-left
letter is a letter (category L) of bidi class R or AL. Characters that
pass are kept. Runs of marks are cut before the text is normalised, so
that NFC never reorders a long run; the text is NFC again after removal.
"""

import functools
import re
import time
import unicodedata

RULES = (
    "tag_chars", "zero_width", "bidi_control", "invisible_format", "mark_run", "private_use",
)  # fmt: skip
# The longest run of combining marks (category M) kept; the rest of a
# longer run is removed before the text is normalised, which takes time in
# proportion to the square of a run's length.
MAX_MARK_RUN = 32
# The deepest embeddings and isolates may nest on a line that passes.
MAX_BIDI_DEPTH = 4

TAG_FIRST, TAG_LAST = 0xE0000, 0xE007F
ZWNJ, ZWJ = 0x200C, 0x200D
ZERO_WIDTH = (0x200B, ZWNJ, ZWJ, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF)
# Embeddings close with U+202C, isolates with U+2069. Overrides (U+202D,
# U+202E) always count.
EMBEDDINGS = (0x202A, 0x202B)
OVERRIDES = (0x202D, 0x202E)
POP_EMBEDDING = 0x202C
ISOLATES = (0x2066, 0x2067, 0x2068)
POP_ISOLATE = 0x2069
BIDI = (*EMBEDDINGS, POP_EMBEDDING, *OVERRIDES, *ISOLATES, POP_ISOLATE)
LRM, RLM = 0x200E, 0x200F
TEXT_PRESENTATION, EMOJI_PRESENTATION = 0xFE0E, 0xFE0F
KEYCAP = 0x20E3
# Characters that show nothing, as (first, last) ranges: C0 controls but
# tab, line feed and carriage return; DEL and the C1 controls; the soft
# hyphen; the combining grapheme joiner; the Arabic letter mark; the Hangul
# fillers; the Mongolian free variation selectors and vowel separator; the
# left-to-right and right-to-left marks; the deprecated format characters;
# the braille blank; the variation selectors; the interlinear annotation
# characters; the musical symbol format characters; the variation
# selectors supplement.
INVISIBLE_FORMAT = (
    (0x00, 0x08), (0x0B, 0x0C), (0x0E, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD),
    (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (LRM, RLM), (0x206A, 0x206F), (0x2800, 0x2800), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0100, 0xE01EF),
)  # fmt: skip

# The RGI emoji tag sequences: a black flag, a subdivision in tag letters,
# then CANCEL TAG.
_FLAG = chr(0x1F3F4)
_CANCEL = chr(TAG_LAST)
RGI_TAG_SEQUENCES = tuple(
    _FLAG + "".join(chr(TAG_FIRST + ord(c)) for c in spec) + _CANCEL
    for spec in ("gbeng", "gbsct", "gbwls")
)

# Code points that may be emoji next to a ZWJ or a presentation selector
# (Extended_Pictographic is within these).
_EMOJI = (
    (0x00A9, 0x00A9), (0x00AE, 0x00AE), (0x203C, 0x203C), (0x2049, 0x2049),
    (0x2122, 0x2122), (0x2139, 0x2139), (0x2190, 0x21FF), (0x2300, 0x23FF),
    (0x24C2, 0x24C2), (0x25A0, 0x27BF), (0x2900, 0x297F), (0x2B00, 0x2BFF),
    (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299),
    (0x1F000, 0x1FAFF),
)  # fmt: skip
_KEYCAP_BASES = frozenset("0123456789#*")
# The characters a presentation selector (U+FE0E, U+FE0F) may follow: the
# emoji that are text by default, whose look the selector chooses. After
# any other character a selector is flagged.
VS_BASES = (
    (0x00A9, 0x00A9), (0x00AE, 0x00AE), (0x203C, 0x203C), (0x2049, 0x2049),
    (0x2122, 0x2122), (0x2139, 0x2139), (0x2194, 0x2199), (0x21A9, 0x21AA),
    (0x231A, 0x231B), (0x2328, 0x2328), (0x23CF, 0x23CF), (0x23E9, 0x23F3),
    (0x23F8, 0x23FA), (0x24C2, 0x24C2), (0x25AA, 0x25AB), (0x25B6, 0x25B6),
    (0x25C0, 0x25C0), (0x25FB, 0x25FE), (0x2600, 0x2604), (0x260E, 0x260E),
    (0x2611, 0x2611), (0x2614, 0x2615), (0x2618, 0x2618), (0x261D, 0x261D),
    (0x2620, 0x2620), (0x2622, 0x2623), (0x2626, 0x2626), (0x262A, 0x262A),
    (0x262E, 0x262F), (0x2638, 0x263A), (0x2640, 0x2640), (0x2642, 0x2642),
    (0x2648, 0x2653), (0x265F, 0x2660), (0x2663, 0x2663), (0x2665, 0x2666),
    (0x2668, 0x2668), (0x267B, 0x267B), (0x267E, 0x267F), (0x2692, 0x2697),
    (0x2699, 0x2699), (0x269B, 0x269C), (0x26A0, 0x26A1), (0x26A7, 0x26A7),
    (0x26AA, 0x26AB), (0x26B0, 0x26B1), (0x26BD, 0x26BE), (0x26C4, 0x26C5),
    (0x26C8, 0x26C8), (0x26CE, 0x26CF), (0x26D1, 0x26D1), (0x26D3, 0x26D4),
    (0x26E9, 0x26EA), (0x26F0, 0x26F5), (0x26F7, 0x26FA), (0x26FD, 0x26FD),
    (0x2702, 0x2702), (0x2705, 0x2705), (0x2708, 0x270D), (0x270F, 0x270F),
    (0x2712, 0x2712), (0x2714, 0x2714), (0x2716, 0x2716), (0x271D, 0x271D),
    (0x2721, 0x2721), (0x2728, 0x2728), (0x2733, 0x2734), (0x2744, 0x2744),
    (0x2747, 0x2747), (0x274C, 0x274C), (0x274E, 0x274E), (0x2753, 0x2755),
    (0x2757, 0x2757), (0x2763, 0x2764), (0x2795, 0x2797), (0x27A1, 0x27A1),
    (0x27B0, 0x27B0), (0x27BF, 0x27BF), (0x2934, 0x2935), (0x2B05, 0x2B07),
    (0x2B1B, 0x2B1C), (0x2B50, 0x2B50), (0x2B55, 0x2B55), (0x3030, 0x3030),
    (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299), (0x1F004, 0x1F004),
    (0x1F0CF, 0x1F0CF), (0x1F170, 0x1F171), (0x1F17E, 0x1F17F), (0x1F18E, 0x1F18E),
    (0x1F202, 0x1F202), (0x1F21A, 0x1F21A), (0x1F22F, 0x1F22F), (0x1F237, 0x1F237),
    (0x1F30D, 0x1F30F), (0x1F315, 0x1F315), (0x1F31C, 0x1F31C), (0x1F321, 0x1F321),
    (0x1F324, 0x1F32C), (0x1F336, 0x1F336), (0x1F378, 0x1F378), (0x1F37D, 0x1F37D),
    (0x1F393, 0x1F393), (0x1F396, 0x1F397), (0x1F399, 0x1F39B), (0x1F39E, 0x1F39F),
    (0x1F3A7, 0x1F3A7), (0x1F3AC, 0x1F3AE), (0x1F3C2, 0x1F3C2), (0x1F3C4, 0x1F3C4),
    (0x1F3C6, 0x1F3C6), (0x1F3CA, 0x1F3CE), (0x1F3D4, 0x1F3E0), (0x1F3ED, 0x1F3ED),
    (0x1F3F3, 0x1F3F3), (0x1F3F5, 0x1F3F5), (0x1F3F7, 0x1F3F7), (0x1F408, 0x1F408),
    (0x1F415, 0x1F415), (0x1F41F, 0x1F41F), (0x1F426, 0x1F426), (0x1F43F, 0x1F43F),
    (0x1F441, 0x1F442), (0x1F446, 0x1F449), (0x1F44D, 0x1F44E), (0x1F453, 0x1F453),
    (0x1F46A, 0x1F46A), (0x1F47D, 0x1F47D), (0x1F4A3, 0x1F4A3), (0x1F4B0, 0x1F4B0),
    (0x1F4B3, 0x1F4B3), (0x1F4B9, 0x1F4B9), (0x1F4BB, 0x1F4BB), (0x1F4BF, 0x1F4BF),
    (0x1F4C8, 0x1F4CB), (0x1F4DA, 0x1F4DA), (0x1F4DF, 0x1F4DF), (0x1F4E4, 0x1F4E6),
    (0x1F4EA, 0x1F4ED), (0x1F4F7, 0x1F4F7), (0x1F4F9, 0x1F4FB), (0x1F4FD, 0x1F4FD),
    (0x1F508, 0x1F508), (0x1F50D, 0x1F50D), (0x1F512, 0x1F513), (0x1F549, 0x1F54A),
    (0x1F550, 0x1F567), (0x1F56F, 0x1F570), (0x1F573, 0x1F579), (0x1F587, 0x1F587),
    (0x1F58A, 0x1F58D), (0x1F590, 0x1F590), (0x1F5A5, 0x1F5A5), (0x1F5A8, 0x1F5A8),
    (0x1F5B1, 0x1F5B2), (0x1F5BC, 0x1F5BC), (0x1F5C2, 0x1F5C4), (0x1F5D1, 0x1F5D3),
    (0x1F5DC, 0x1F5DE), (0x1F5E1, 0x1F5E1), (0x1F5E3, 0x1F5E3), (0x1F5E8, 0x1F5E8),
    (0x1F5EF, 0x1F5EF), (0x1F5F3, 0x1F5F3), (0x1F5FA, 0x1F5FA), (0x1F610, 0x1F610),
    (0x1F687, 0x1F687), (0x1F68D, 0x1F68D), (0x1F691, 0x1F691), (0x1F694, 0x1F694),
    (0x1F698, 0x1F698), (0x1F6AD, 0x1F6AD), (0x1F6B2, 0x1F6B2), (0x1F6B9, 0x1F6BA),
    (0x1F6BC, 0x1F6BC), (0x1F6CB, 0x1F6CB), (0x1F6CD, 0x1F6CF), (0x1F6E0, 0x1F6E5),
    (0x1F6E9, 0x1F6E9), (0x1F6F0, 0x1F6F0), (0x1F6F3, 0x1F6F3),
)  # fmt: skip
_VS_BASE_SET = frozenset(cp for a, b in VS_BASES for cp in range(a, b + 1))
# Scripts whose letters join, where ZWNJ and ZWJ choose a letter's form:
# Arabic (Persian, Urdu and others) and the Indic scripts, Devanagari to
# Sinhala.
_JOINING = (
    (0x0600, 0x06FF), (0x0750, 0x077F), (0x0870, 0x08FF), (0x0900, 0x0DFF),
    (0xFB50, 0xFDFF), (0xFE70, 0xFEFC),
)  # fmt: skip
# Blocks that hold the right-to-left letters.
_RTL_BLOCKS = (
    (0x0590, 0x08FF), (0xFB1D, 0xFDFF), (0xFE70, 0xFEFC), (0x10800, 0x10FFF),
    (0x1E800, 0x1EFFF),
)  # fmt: skip
# Where a bidi paragraph, and so a line here, ends.
_LINE_BREAK = re.compile("[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
# How many hits pass between two looks at the deadline.
_DEADLINE_EVERY = 1024


class ScanTimeout(Exception):
    """scan() reached its deadline before the end of the text."""


def _within(cp: int, ranges) -> bool:
    return any(low <= cp <= high for low, high in ranges)


def _class(ranges) -> str:
    """A regular expression character class of (first, last) ranges."""
    return (
        "["
        + "".join(
            re.escape(chr(a)) if a == b else f"{re.escape(chr(a))}-{re.escape(chr(b))}"
            for a, b in ranges
        )
        + "]"
    )


def _hidden_ranges() -> list[tuple[int, int]]:
    """The Co and Cn code points outside the tag block, as ranges. Planes 4
    to 13 hold no assigned character, and planes 15 and 16 are private use
    but for their last two (Cn), so only planes 0 to 3 and 14 are read
    character by character; a range open at the end of plane 3 runs on
    into planes 4 to 13."""
    found, start = [], None
    for cp in [*range(0x40000), *range(0xE0000, 0xF0000)]:
        tag = TAG_FIRST <= cp <= TAG_LAST
        hidden = not tag and unicodedata.category(chr(cp)) in ("Co", "Cn")
        if hidden and start is None:
            start = cp
        elif not hidden and start is not None:
            found.append((start, cp - 1))
            start = None
    if start is not None:
        found.append((start, 0xEFFFF))
    found.append((0xF0000, 0x10FFFF))
    return sorted(found)


_HIDDEN = _hidden_ranges()


def _mark_ranges() -> list[tuple[int, int]]:
    """The combining marks (category M) as ranges; planes 0 to 3 and 14
    hold them all."""
    found, start = [], None
    for cp in [*range(0x40000), *range(0xE0000, 0xF0000), 0x110000]:
        mark = cp < 0x110000 and unicodedata.category(chr(cp))[0] == "M"
        if mark and start is None:
            start = cp
        elif not mark and start is not None:
            found.append((start, cp - 1))
            start = None
    return found


# Every character any rule looks at. The class is split at the end of the
# BMP, and the second part guarded, so the regular expression engine checks
# most text against a bitmap instead of hundreds of ranges.
_ALL = [
    *((c, c) for c in ZERO_WIDTH),
    *((c, c) for c in BIDI),
    *INVISIBLE_FORMAT,
    (TAG_FIRST, TAG_LAST),
    *_HIDDEN,
]
_BMP = sorted(r for r in _ALL if r[1] <= 0xFFFF)
_ASTRAL = sorted(r for r in _ALL if r[0] > 0xFFFF)
_CANDIDATE = re.compile(_class(_BMP) + "|(?=[\U00010000-\U0010ffff])" + _class(_ASTRAL))


def _ranges(points) -> list[tuple[int, int]]:
    """Sorted code points as (first, last) ranges."""
    found = []
    for cp in points:
        if found and found[-1][1] == cp - 1:
            found[-1] = (found[-1][0], cp)
        else:
            found.append((cp, cp))
    return found


def _split_class(ranges) -> re.Pattern:
    """A pattern for one character of ranges, split at the end of the BMP
    as _CANDIDATE is."""
    bmp = [r for r in ranges if r[1] <= 0xFFFF]
    astral = [r for r in ranges if r[0] > 0xFFFF]
    return re.compile(_class(bmp) + "|(?=[\U00010000-\U0010ffff])" + _class(astral))


_MARK = _split_class(_mark_ranges()).pattern
# More than MAX_MARK_RUN combining marks in a row.
_MARK_RUN = re.compile(f"(?:{_MARK}){{{MAX_MARK_RUN + 1},}}")

# A right-to-left letter: category L, bidi class R or AL.
_RTL = _split_class(
    _ranges(
        cp
        for low, high in _RTL_BLOCKS
        for cp in range(low, high + 1)
        if unicodedata.bidirectional(chr(cp)) in ("R", "AL")
        and unicodedata.category(chr(cp))[0] == "L"
    )
)


# The rule of each code point a rule names; any other candidate is
# private use or unassigned.
_RULE_OF = {
    **{cp: "invisible_format" for a, b in INVISIBLE_FORMAT for cp in range(a, b + 1)},
    **dict.fromkeys(BIDI, "bidi_control"),
    **dict.fromkeys(ZERO_WIDTH, "zero_width"),
    **dict.fromkeys(range(TAG_FIRST, TAG_LAST + 1), "tag_chars"),
}


@functools.lru_cache(maxsize=4096)
def _is_emoji(ch: str) -> bool:
    return _within(ord(ch), _EMOJI) and unicodedata.category(ch) != "Cn"


@functools.lru_cache(maxsize=4096)
def _is_joining_letter(ch: str) -> bool:
    return _within(ord(ch), _JOINING) and unicodedata.category(ch)[0] in "LM"


def _joiner_passes(text: str, i: int) -> bool:
    """Whether the ZWNJ or ZWJ at i stands alone between two characters
    that use it: emoji for a ZWJ, joining letters for either."""
    if i == 0 or i + 1 >= len(text):
        return False
    # A run never passes: a zero-width character is neither an emoji nor a
    # letter.
    before, after = text[i - 1], text[i + 1]
    if ord(text[i]) == ZWJ and (
        _is_emoji(before) or (ord(before) == EMOJI_PRESENTATION and i >= 2
                              and _is_emoji(text[i - 2]))
    ) and _is_emoji(after):  # fmt: skip
        return True
    return _is_joining_letter(before) and _is_joining_letter(after)


def _selector_passes(text: str, i: int) -> bool:
    """Whether the presentation selector at i follows one of VS_BASES, or
    is the U+FE0F of a keycap."""
    if i == 0:
        return False
    before = text[i - 1]
    if ord(text[i]) == EMOJI_PRESENTATION and before in _KEYCAP_BASES:
        return i + 1 < len(text) and ord(text[i + 1]) == KEYCAP
    return ord(before) in _VS_BASE_SET


def _mark_in_run(text: str, i: int) -> bool:
    """Whether the U+200E or U+200F at i has another of them beside it."""
    return (i > 0 and ord(text[i - 1]) in (LRM, RLM)) or (
        i + 1 < len(text) and ord(text[i + 1]) in (LRM, RLM)
    )


def cap_mark_runs(text: str) -> tuple[str, int]:
    """text with each run of combining marks cut to MAX_MARK_RUN, and how
    many marks were cut. Linear in the text."""
    parts, last, cut = [], 0, 0
    for run in _MARK_RUN.finditer(text):
        keep = run.start() + MAX_MARK_RUN
        parts.append(text[last:keep])
        cut += run.end() - keep
        last = run.end()
    parts.append(text[last:])
    return "".join(parts), cut


def _balanced(line: str) -> bool:
    """Whether the line has no override, and every embedding and isolate
    it opens is closed, in order, and none closes what it did not open."""
    stack = []
    for ch in line:
        cp = ord(ch)
        if cp in OVERRIDES:
            return False
        if cp in EMBEDDINGS or cp in ISOLATES:
            stack.append(cp in ISOLATES)
            if len(stack) > MAX_BIDI_DEPTH:
                return False
        elif cp in (POP_EMBEDDING, POP_ISOLATE) and (
            not stack or stack.pop() != (cp == POP_ISOLATE)
        ):
            return False
    return not stack


def _line_at(text: str, i: int, after: int) -> tuple[int, int]:
    """The (start, end) of the line that holds index i, where no line ends
    between after and that line: each part of text is searched once."""
    start = after
    for match in _LINE_BREAK.finditer(text, after, i):
        start = match.end()
    found = _LINE_BREAK.search(text, i)
    return start, found.start() if found else len(text)


def _flag_positions(text: str) -> set[int]:
    """The index of every tag character inside an RGI tag sequence."""
    inside = set()
    for sequence in RGI_TAG_SEQUENCES:
        at = text.find(sequence)
        while at >= 0:
            inside.update(range(at + 1, at + len(sequence)))
            at = text.find(sequence, at + len(sequence))
    return inside


# Passes scan() makes at most: a removal can make a neighbour count (a
# soft hyphen between two U+200E leaves them side by side).
MAX_PASSES = 3


def scan(text: str, deadline: float | None = None) -> tuple[str, dict[str, int]]:
    """(clean, counts): text NFC, without the characters the rules flag,
    and how many each rule flagged; a rule that flagged none is left out.
    The rules run again on what is left until a pass removes nothing, at
    most MAX_PASSES times. ScanTimeout once time.monotonic() passes
    deadline."""
    counts: dict[str, int] = {}
    for _ in range(MAX_PASSES):
        text, found = _scan_once(text, deadline)
        for rule, n in found.items():
            counts[rule] = counts.get(rule, 0) + n
        if not found:
            break
    return text, counts


def _scan_once(text: str, deadline: float | None) -> tuple[str, dict[str, int]]:
    """One pass of the rules over text."""
    text, cut = cap_mark_runs(text)
    text = unicodedata.normalize("NFC", text)
    flags = _flag_positions(text) if _CANCEL in text else set()
    lines: dict[int, tuple[bool, bool]] = {}  # start -> (RTL letters, bidi passes)
    flagged: list[int] = []
    counts: dict[str, int] = {}
    line_start, line_end = 0, 0
    for n, hit in enumerate(_CANDIDATE.finditer(text)):
        if (
            deadline is not None
            and n % _DEADLINE_EVERY == 0
            and time.monotonic() > deadline
        ):
            raise ScanTimeout
        i = hit.start()
        cp = ord(text[i])
        rule = _RULE_OF.get(cp, "private_use")
        if rule == "tag_chars":
            if i in flags:
                continue
        elif rule == "zero_width":
            if cp in (ZWNJ, ZWJ) and _joiner_passes(text, i):
                continue
        elif cp in (TEXT_PRESENTATION, EMOJI_PRESENTATION):
            if _selector_passes(text, i):
                continue
        elif rule == "bidi_control" or cp in (LRM, RLM):
            if i >= line_end:
                line_start, line_end = _line_at(text, i, line_end)
            if line_start not in lines:
                line = text[line_start:line_end]
                rtl = _RTL.search(line) is not None
                lines[line_start] = (rtl, rtl and _balanced(line))
            rtl, passes = lines[line_start]
            if rule == "bidi_control":
                if passes:
                    continue
            elif rtl and not _mark_in_run(text, i):
                continue
        flagged.append(i)
        counts[rule] = counts.get(rule, 0) + 1
    parts, last = [], 0
    for i in flagged:
        parts.append(text[last:i])
        last = i + 1
    parts.append(text[last:])
    # Removal can join two runs of marks, and the first NFC can lengthen
    # one (U+0344 is two marks).
    clean, more = cap_mark_runs("".join(parts))
    clean = unicodedata.normalize("NFC", clean)  # composes; no run grows
    if cut + more:
        counts["mark_run"] = cut + more
    return clean, counts
