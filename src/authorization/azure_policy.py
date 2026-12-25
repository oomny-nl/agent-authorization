"""An evaluator for exactly the Azure Policy constructs that this project uses.

Source: Microsoft Learn, "Azure Policy definition structure" (policy rule, conditions, count,
aliases, `field()`, `current()`) and "Template functions" (string, array). It reads the same JSON
that Terraform assigns (`terraform/policies/*.json`), so the tests check the meaning of that JSON.
This does not prove Azure behavior; for that, DESIGN.md lists an acceptance test in a test
subscription. A construct that is not covered here is an error and never a silent `false`.

Semantics that matter: condition operators (`equals`, `in`, `like`, ...) compare text
case-insensitively; the template function `contains()` compares exactly. That is why the
federation rule builds its key with `contains()` and only lower-cases the resource ID.
"""

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from authorization.model import within

SOURCE = Path(__file__).resolve().parents[2] / "terraform" / "policies"
# ARM resource IDs are case-insensitive, also in the segment `providers`.
_PROVIDERS = re.compile("/providers/", re.IGNORECASE)
_TOKEN = re.compile(
    r"\s*(?:(?P<text>'(?:[^']|'')*')|(?P<number>\d+)|(?P<name>[A-Za-z_]\w*)|(?P<symbol>[().,]))"
)


class AzurePolicyError(ValueError):
    """The definition uses a construct that this evaluator does not know."""


@dataclass(frozen=True)
class Resource:
    """An ARM resource the way Policy sees it: ID, type and properties."""

    id: str
    type: str
    properties: Mapping[str, Any] = field(default_factory=dict)

    @property
    def name(self) -> str:
        """The last segment of the ID."""
        return self.id.rstrip("/").rsplit("/", 1)[-1]

    @property
    def full_name(self) -> str:
        """`field('fullName')`: for a child resource `<parent>/<child>`."""
        # .../providers/<namespace>/<type>/<name>/<childtype>/<childname>
        segments = _PROVIDERS.split(self.id)[-1].split("/")
        return "/".join(segments[2::2])

    @property
    def resource_group(self) -> str:
        """The ID of the resource group that contains the resource."""
        return "/".join(self.id.split("/")[:5])


@dataclass(frozen=True)
class Assignment:
    """A policy assignment: scope, exclusions and parameter values."""

    scope: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    not_scopes: tuple[str, ...] = ()


def load(name: str) -> dict[str, Any]:
    """A definition from `terraform/policies/<name>.json`."""
    return json.loads((SOURCE / f"{name}.json").read_text(encoding="utf-8"))


def evaluate(
    definition: Mapping[str, Any], assignment: Assignment, resource: Resource
) -> str | None:
    """The effect (`Deny`, `Audit`) if the assignment covers this resource and the rule matches.

    Raises:
        AzurePolicyError: on an unknown mode, operator or function, or a missing parameter.
    """
    if definition.get("mode") != "All":
        raise AzurePolicyError(f"Mode {definition.get('mode')!r} is not supported; use All")
    if not within(resource.id, assignment.scope) or any(
        within(resource.id, n) for n in assignment.not_scopes
    ):
        return None
    context = _Context(resource, _parameters(definition, assignment))
    rule = definition["policyRule"]
    if not context.condition(rule["if"]):
        return None
    effect = str(context.value(rule["then"]["effect"]))
    return None if effect.lower() == "disabled" else effect


def _parameters(definition: Mapping[str, Any], assignment: Assignment) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for name, spec in definition.get("parameters", {}).items():
        if name in assignment.parameters:
            values[name] = assignment.parameters[name]
        elif "defaultValue" in spec:
            values[name] = spec["defaultValue"]
        else:
            raise AzurePolicyError(f"Parameter {name!r} has no value in the assignment")
    return values


def _text_equal(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return a == b


def _as_list(b: Any) -> Sequence[Any]:
    if not isinstance(b, list):
        raise AzurePolicyError(f"Expected a list, got {b!r}")
    return b


def _like(a: Any, b: Any) -> bool:
    pattern = ".*".join(re.escape(d) for d in str(b).split("*"))
    return isinstance(a, str) and re.fullmatch(pattern, a, re.IGNORECASE) is not None


def _contains_text(a: Any, b: Any) -> bool:
    return isinstance(a, str) and str(b).lower() in a.lower()


def _exists(a: Any, b: Any) -> bool:
    return (a is not None) == (str(b).lower() == "true")


_OPERATORS: dict[str, Callable[[Any, Any], bool]] = {
    "equals": _text_equal,
    "notEquals": lambda a, b: not _text_equal(a, b),
    "in": lambda a, b: any(_text_equal(a, x) for x in _as_list(b)),
    "notIn": lambda a, b: not any(_text_equal(a, x) for x in _as_list(b)),
    "like": _like,
    "notLike": lambda a, b: not _like(a, b),
    "contains": _contains_text,
    "notContains": lambda a, b: not _contains_text(a, b),
    "exists": _exists,
    "greater": lambda a, b: a > b,
    "less": lambda a, b: a < b,
    "greaterOrEquals": lambda a, b: a >= b,
    "lessOrEquals": lambda a, b: a <= b,
}


class _Context:
    """Evaluation of conditions and template functions for one resource."""

    def __init__(self, resource: Resource, parameters: Mapping[str, Any]) -> None:
        self.resource = resource
        self.parameters = parameters
        self.current: dict[str, Any] = {}

    def condition(self, c: Mapping[str, Any]) -> bool:
        if "allOf" in c:
            return all(self.condition(x) for x in c["allOf"])
        if "anyOf" in c:
            return any(self.condition(x) for x in c["anyOf"])
        if "not" in c:
            return not self.condition(c["not"])
        if "count" in c:
            actual: Any = self._count(c["count"])
        elif "field" in c:
            actual = self.field(c["field"], single=True)
        elif "value" in c:
            actual = self.value(c["value"])
        else:
            raise AzurePolicyError(f"Unknown condition: {sorted(c)}")
        return self._compare(actual, c)

    def _compare(self, actual: Any, c: Mapping[str, Any]) -> bool:
        operators = [k for k in c if k in _OPERATORS]
        unknown = set(c) - set(_OPERATORS) - {"field", "value", "count"}
        if len(operators) != 1 or unknown:
            raise AzurePolicyError(f"Condition must have exactly one known operator: {sorted(c)}")
        operator = operators[0]
        return _OPERATORS[operator](actual, self.value(c[operator]))

    def _count(self, spec: Mapping[str, Any]) -> int:
        alias = spec.get("field")
        if not isinstance(alias, str) or not alias.endswith("[*]"):
            raise AzurePolicyError("Only a field count over a `[*]` alias is supported")
        elements = self.field(alias) or []
        total = 0
        for element in elements:
            self.current[alias] = element
            total += "where" not in spec or self.condition(spec["where"])
        self.current.pop(alias, None)
        return total

    def field(self, alias: str, *, single: bool = False) -> Any:
        """The value of an alias or field; `None` if it does not exist for this type."""
        fixed = {
            "type": self.resource.type,
            "name": self.resource.name,
            "fullName": self.resource.full_name,
            "id": self.resource.id,
        }
        if alias in fixed:
            return fixed[alias]
        if single and alias.endswith("[*]"):
            raise AzurePolicyError(f"A `[*]` alias outside count is not supported: {alias}")
        prefix = self.resource.type + "/"
        if not alias.lower().startswith(prefix.lower()):
            return None
        value: Any = self.resource.properties
        for part in alias[len(prefix) :].removesuffix("[*]").split("."):
            value = value.get(part) if isinstance(value, Mapping) else None
        return value

    def value(self, w: Any) -> Any:
        """A literal value or a template expression `[...]`."""
        if isinstance(w, str) and w.startswith("[") and w.endswith("]") and not w.startswith("[["):
            return _Expression(w[1:-1], self).read()
        return w

    def function(self, name: str, args: list[Any]) -> Any:
        functions: dict[str, Callable[..., Any]] = {
            "concat": _concat,
            "tolower": lambda s: str(s).lower(),
            "first": lambda x: x[0] if x else None,
            "split": lambda s, d: str(s).split(d),
            "contains": _contains,
            "createarray": lambda *a: list(a),
            "parameters": lambda n: self.parameters[n],
            "field": self.field,
            "current": lambda a: self.current[a],
            "resourcegroup": lambda: {"id": self.resource.resource_group},
        }
        if name.lower() not in functions:
            raise AzurePolicyError(f"Template function {name!r} is not supported")
        return functions[name.lower()](*args)


def _concat(*parts: Any) -> Any:
    if parts and isinstance(parts[0], list):
        return [x for d in parts for x in d]
    return "".join(str(d) for d in parts)


def _contains(container: Any, item: Any) -> bool:
    """The template function: exact, also for text (Template functions, string)."""
    if isinstance(container, str):
        return str(item) in container
    if isinstance(container, Mapping):
        return item in container
    return any(isinstance(x, type(item)) and x == item for x in container)


class _Expression:
    """Recursive descent parser for function calls, text, numbers and `.property`."""

    def __init__(self, text: str, context: _Context) -> None:
        self.tokens = self._tokens(text)
        self.position = 0
        self.context = context

    @staticmethod
    def _tokens(text: str) -> list[tuple[str, str]]:
        tokens, i = [], 0
        while i < len(text.rstrip()):
            match = _TOKEN.match(text, i)
            if not match:
                raise AzurePolicyError(f"Unreadable expression at {text[i:]!r}")
            kind = match.lastgroup or ""
            tokens.append((kind, match[kind]))
            i = match.end()
        return tokens

    def _next(self) -> tuple[str, str]:
        if self.position >= len(self.tokens):
            raise AzurePolicyError("Expression ends unexpectedly")
        token = self.tokens[self.position]
        self.position += 1
        return token

    def _expect(self, char: str) -> None:
        if self._next() != ("symbol", char):
            raise AzurePolicyError(f"Expected {char!r} in the expression")

    def read(self) -> Any:
        value = self._term()
        if self.position != len(self.tokens):
            raise AzurePolicyError("Expression contains more than one term")
        return value

    def _term(self) -> Any:
        kind, text = self._next()
        if kind == "text":
            value: Any = text[1:-1].replace("''", "'")
        elif kind == "number":
            value = int(text)
        elif kind == "name" and text in ("true", "false"):
            value = text == "true"
        elif kind == "name":
            value = self.context.function(text, self._arguments())
        else:
            raise AzurePolicyError(f"Unexpected {text!r} in the expression")
        while self.position < len(self.tokens) and self.tokens[self.position] == ("symbol", "."):
            self.position += 1
            value = _property(value, self._next()[1])
        return value

    def _arguments(self) -> list[Any]:
        self._expect("(")
        args: list[Any] = []
        if self.tokens[self.position] == ("symbol", ")"):
            self.position += 1
            return args
        while True:
            args.append(self._term())
            kind, text = self._next()
            if text == ")":
                return args
            if (kind, text) != ("symbol", ","):
                raise AzurePolicyError(f"Expected ',' or ')' in the expression, got {text!r}")


def _property(object_: object, name: str) -> Any:
    """`object.name` in an expression, such as `resourceGroup().id`."""
    if not isinstance(object_, Mapping) or name not in object_:
        raise AzurePolicyError(f"Property {name!r} does not exist in the expression")
    return object_[name]


FIC = "fic-policy"
TYPES = "identity-types-policy"
IDENTITY_TYPES = (
    "Microsoft.ManagedIdentity/userAssignedIdentities",
    "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials",
)


def assignments(policy: Any) -> tuple[tuple[str, Assignment], ...]:
    """The policy assignments that follow from the policy (the way `terraform/policy.tf` sets them).

    The federation rule applies on every subscription where the policy has identities (also runtime)
    or scopes; the type rule only on the identities RG and the broker RG.
    """
    federations = sorted({f.key for f in policy.federations()})
    runtime = [f.identity for f in policy.runtime]
    subscriptions = {
        "/".join(s.split("/")[:3]).lower(): "/".join(s.split("/")[:3])
        for s in (policy.identities_rg, policy.broker_rg, *policy.subscriptions(), *runtime)
    }
    fic = tuple(
        (FIC, Assignment(a, {"allowedFederations": federations, "effect": "Deny"}))
        for a in sorted(subscriptions.values(), key=str.lower)
    )
    types = tuple(
        (TYPES, Assignment(rg, {"allowedTypes": list(IDENTITY_TYPES), "effect": "Deny"}))
        for rg in (policy.identities_rg, policy.broker_rg)
    )
    return fic + types
