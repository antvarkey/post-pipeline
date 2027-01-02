"""Skip regular expressions that cannot match, without changing what is found.

Nearly every rule needs some fixed text, such as "rsa" or "sha1". Finding fixed text is far faster than running a
regular expression, so a rule only runs on the lines that contain the text it needs.
"""
from __future__ import annotations

import functools
import re
from bisect import bisect_right
from collections.abc import Iterable
from itertools import accumulate

try:
    from re import _parser as parser   # Python 3.11+
except ImportError:
    import sre_parse as parser


@functools.cache
def needed(pattern: re.Pattern) -> frozenset[str] | None:
    """Strings of which at least one is in every match, case-folded. None if that cannot be worked out."""
    return _needed(parser.parse(pattern.pattern, pattern.flags))


def _needed(nodes) -> frozenset[str] | None:
    options, run = [], ""
    for op, value in nodes:
        name = str(op)
        if name == "LITERAL":
            run += chr(value)
            continue
        options.append(frozenset([run.casefold()]))
        run = ""
        if name == "SUBPATTERN":
            options.append(_needed(value[-1]))
        elif name in {"MAX_REPEAT", "MIN_REPEAT"} and value[0] >= 1:
            options.append(_needed(value[2]))
        elif name == "BRANCH":
            branches = [_needed(branch) for branch in value[1]]
            options.append(None if None in branches else frozenset().union(*branches))
    options.append(frozenset([run.casefold()]))
    # The option whose shortest string is longest rules out the most lines. One character rules out almost none.
    best = max((o for o in options if o), key=lambda o: min(map(len, o)), default=frozenset([""]))
    return best if min(map(len, best)) > 1 else None


class Lines:
    """The lines of one file, ready to be asked which rules could match where."""

    def __init__(self, lines: list[str]):
        folded = [line.casefold() for line in lines]
        self.text, self.starts = "\n".join(folded), [0, *accumulate(len(line) + 1 for line in folded)]

    def candidates(self, rules: list, pattern=lambda rule: rule) -> dict[int, list]:
        """Line index to the rules that could match that line, in their original order."""
        found: dict[int, list] = {}
        for rule in rules:
            for number in self._with_any(needed(pattern(rule))):
                found.setdefault(number, []).append(rule)
        return found

    def _with_any(self, literals: frozenset[str] | None) -> Iterable[int]:
        if literals is None:
            return range(len(self.starts) - 1)
        numbers = set()
        for literal in literals:
            at = self.text.find(literal)
            while at >= 0:
                number = bisect_right(self.starts, at) - 1
                numbers.add(number)
                at = self.text.find(literal, self.starts[number + 1])   # once per line is enough
        return numbers
