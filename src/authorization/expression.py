"""The expression language of flexible federation (claimsMatchingExpression, languageVersion 1).

Grammar according to Microsoft Learn: `claims['<claim>'] <eq|matches> '<value>'`, joined with
` and `. `matches` knows `*` (zero or more characters) and `?` (exactly one character). A single
quote in the value is doubled.
"""

import re
from dataclasses import dataclass

_PART = re.compile(
    r"claims\['(?P<claim>[A-Za-z_]+)'\] (?P<op>eq|matches) '(?P<value>(?:[^']|'')*)'"
)
_AND = " and "


class ExpressionError(ValueError):
    """The expression does not follow the grammar of languageVersion 1."""


@dataclass(frozen=True)
class Comparison:
    """One comparison from an expression."""

    claim: str
    operator: str
    value: str

    def matches(self, claims: dict[str, object]) -> bool:
        """Does this comparison match the claims of a token?"""
        found = claims.get(self.claim)
        if found is None:
            return False
        if self.operator == "eq":
            return str(found) == self.value
        return pattern(self.value).fullmatch(str(found)) is not None


def pattern(wildcards: str) -> re.Pattern[str]:
    """Translate a `matches` value with `*` and `?` into a regular expression."""
    parts = []
    for char in wildcards:
        if char == "*":
            parts.append(".*")
        elif char == "?":
            parts.append(".")
        else:
            parts.append(re.escape(char))
    return re.compile("".join(parts), re.DOTALL)


def parse(text: str) -> tuple[Comparison, ...]:
    """Parse an expression into comparisons.

    Raises:
        ExpressionError: with the position where the expression departs from the grammar.
    """
    parts: list[Comparison] = []
    position = 0
    while True:
        match = _PART.match(text, position)
        if match is None:
            raise ExpressionError(
                f"Unexpected text at position {position}: {text[position:][:40]!r}"
            )
        value = match["value"].replace("''", "'")
        parts.append(Comparison(match["claim"], match["op"], value))
        position = match.end()
        if position == len(text):
            return tuple(parts)
        if not text.startswith(_AND, position):
            raise ExpressionError(f"Expected ' and ' at position {position} in {text!r}")
        position += len(_AND)


def matches(text: str, claims: dict[str, object]) -> bool:
    """Does Entra ID accept a token with these claims under this expression?"""
    return all(part.matches(claims) for part in parse(text))


def claims_in(text: str) -> set[str]:
    """Which claims does the expression check?"""
    return {part.claim for part in parse(text)}
