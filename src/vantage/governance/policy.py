"""License policy engine.

Loads ``third_party/policy/license-policy.yaml`` and classifies SPDX license
identifiers. This is deliberately mechanical: it never concludes that a license
is legally acceptable, only which policy bucket (allow / review / block) applies
so that the build gate and inventory tooling behave consistently.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

import yaml

from vantage.domain.common import LicenseClass


@dataclass(frozen=True)
class PolicyDecision:
    license_id: str
    license_class: LicenseClass
    action: str  # allow | review | block
    reason: str


class LicensePolicy:
    def __init__(
        self,
        class_to_spdx: dict[LicenseClass, frozenset[str]],
        unknown_action: str,
        arms_length_integration_types: frozenset[str],
    ) -> None:
        self._class_to_spdx = class_to_spdx
        self._unknown_action = unknown_action
        self.arms_length_integration_types = arms_length_integration_types
        self._spdx_to_class: dict[str, LicenseClass] = {}
        for cls, ids in class_to_spdx.items():
            for spdx in ids:
                self._spdx_to_class[spdx.lower()] = cls

    @classmethod
    def load(cls, path: str | Path) -> LicensePolicy:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        classes: dict[LicenseClass, frozenset[str]] = {}
        for name, body in data.get("classes", {}).items():
            classes[LicenseClass(name)] = frozenset(body.get("spdx", []))
        return cls(
            class_to_spdx=classes,
            unknown_action=data.get("unknown_action", "block"),
            arms_length_integration_types=frozenset(data.get("arms_length_integration_types", [])),
        )

    _ACTION_BY_CLASS: ClassVar[dict[LicenseClass, str]] = {
        LicenseClass.GREEN: "allow",
        LicenseClass.YELLOW: "review",
        LicenseClass.RED: "block",
    }

    def classify(self, license_id: str) -> PolicyDecision:
        """Classify a (possibly compound) SPDX license expression.

        Parentheses and SPDX operator precedence (``WITH`` > ``AND`` > ``OR``)
        are honoured by a real recursive-descent parse, so a RED operand that is
        ``AND``-ed with a parenthesised ``OR`` group cannot be discarded as the
        "most permissive" choice. For an ``OR`` the most permissive operand wins
        (the distributor may elect it); for an ``AND`` the most restrictive wins
        (every operand's obligations apply). A malformed expression degrades to a
        single unknown leaf rather than mis-parsing.
        """
        raw = (license_id or "").strip()
        if not raw:
            return PolicyDecision(license_id, LicenseClass.UNKNOWN, self._unknown_action, "empty")
        parser = _ExprParser(_tokenize(raw), self)
        try:
            cls, reason = parser.parse()
        except _ParseError:
            cls = self._leaf_class(raw)
            reason = "unparseable expression -> leaf lookup"
        return PolicyDecision(raw, cls, self._action_for(cls), reason)

    def _action_for(self, cls: LicenseClass) -> str:
        if cls is LicenseClass.UNKNOWN:
            return self._unknown_action
        return self._ACTION_BY_CLASS[cls]

    def _leaf_class(self, leaf: str) -> LicenseClass:
        base = leaf
        low = leaf.lower()
        if " with " in low:  # classify the base license of "A WITH exception"
            base = leaf[: low.index(" with ")]
        base = base.strip().strip("()").strip()
        return self._spdx_to_class.get(base.lower(), LicenseClass.UNKNOWN)


class _ParseError(Exception):
    pass


def _tokenize(expr: str) -> list[str]:
    tokens: list[str] = []
    buf = ""
    for ch in expr:
        if ch in "()":
            if buf.strip():
                tokens.append(buf.strip())
            buf = ""
            tokens.append(ch)
        elif ch.isspace():
            if buf.strip():
                tokens.append(buf.strip())
            buf = ""
        else:
            buf += ch
    if buf.strip():
        tokens.append(buf.strip())
    return tokens


_OPERATORS = {"AND", "OR", "WITH"}


class _ExprParser:
    """Recursive-descent parser for SPDX expressions.

    Grammar (lowest precedence first)::

        or_expr  := and_expr ( "OR"  and_expr )*
        and_expr := factor   ( "AND" factor   )*
        factor   := "(" or_expr ")" | LICENSE ( "WITH" EXCEPTION )?
    """

    def __init__(self, tokens: list[str], policy: LicensePolicy) -> None:
        self._t = tokens
        self._i = 0
        self._p = policy

    def parse(self) -> tuple[LicenseClass, str]:
        cls, reason = self._or()
        if self._i != len(self._t):
            raise _ParseError
        return cls, reason

    def _peek(self) -> str | None:
        return self._t[self._i] if self._i < len(self._t) else None

    def _advance(self) -> str | None:
        tok = self._peek()
        self._i += 1
        return tok

    def _or(self) -> tuple[LicenseClass, str]:
        cls, reason = self._and()
        while (self._peek() or "").upper() == "OR":
            self._advance()
            rcls, _ = self._and()
            if _severity(rcls) < _severity(cls):  # most permissive wins
                cls = rcls
            reason = "OR -> most permissive"
        return cls, reason

    def _and(self) -> tuple[LicenseClass, str]:
        cls, reason = self._factor()
        while (self._peek() or "").upper() == "AND":
            self._advance()
            rcls, _ = self._factor()
            if _severity(rcls) > _severity(cls):  # most restrictive wins
                cls = rcls
            reason = "AND -> most restrictive"
        return cls, reason

    def _factor(self) -> tuple[LicenseClass, str]:
        tok = self._peek()
        if tok is None:
            raise _ParseError
        if tok == "(":
            self._advance()
            cls, reason = self._or()
            if self._peek() != ")":
                raise _ParseError
            self._advance()
            return cls, reason
        if tok == ")" or tok.upper() in _OPERATORS:
            raise _ParseError
        self._advance()  # consume the license id
        if (self._peek() or "").upper() == "WITH":
            self._advance()
            exc = self._advance()  # consume the exception id
            if exc is None or exc in ("(", ")") or exc.upper() in _OPERATORS:
                raise _ParseError
        cls = self._p._spdx_to_class.get(tok.lower(), LicenseClass.UNKNOWN)
        return cls, ("policy table" if cls is not LicenseClass.UNKNOWN else "not in policy table")


_SEVERITY = {
    LicenseClass.GREEN: 0,
    LicenseClass.YELLOW: 1,
    LicenseClass.UNKNOWN: 2,
    LicenseClass.RED: 3,
}


def _severity(cls: LicenseClass) -> int:
    return _SEVERITY[cls]
