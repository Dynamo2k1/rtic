"""Data-only control packs (spec §8, ADR-0009) and deterministic applicability evaluation.

A pack is validated JSON. It never contains code. Applicability is decided by a small, fixed
predicate vocabulary evaluated over observed operation metadata. The first matching rule wins,
otherwise the default applies. Every result carries its rationale.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from importlib import resources
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PACK_SCHEMA_VERSION = 1
Applicability = Literal["unknown", "applicable", "not_applicable"]
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
_OPERATION_PREDICATES = frozenset(
    {
        "method_in",
        "protocol",
        "graphql_operation_type",
        "parameter_name_suffix",
        "path_has_numeric_or_uuid_segment",
        "path_keyword",
        "has_parameter_location",
    }
)
# Interfaces are web origins (from HAR, Burp, OpenAPI) and network services (from nmap).
_INTERFACE_PREDICATES = frozenset(
    {
        "interface_kind",
        "service_in",
        "port_in",
        "transport",
        "tls",
        "service_identified",
        "version_known",
    }
)
# Entities are directory objects (SharpHound) and cloud resources. Flags are booleans reported by
# the collector; a flag that was not reported matches neither flag_true nor flag_false.
_ENTITY_PREDICATES = frozenset({"entity_kind", "object_type_in", "flag_true", "flag_false"})
ENTITY_FLAGS = frozenset(
    {
        # Active Directory (SharpHound)
        "enabled",
        "hasspn",
        "dontreqpreauth",
        "unconstraineddelegation",
        "constrained_delegation",
        "trustedtoauth",
        "rbcd",
        "pwdneverexpires",
        "passwordnotreqd",
        "admincount",
        "sensitive",
        "haslaps",
        "domain_controller",
        "sidhistory",
        "privileged_group",
        "has_trusts",
        "sid_filtering_disabled",
        # Cloud accounts (Prowler): the import reported resources of this area
        "resources_reported",
    }
)
_COMBINATORS = frozenset({"all", "any"})
_PREDICATES = _OPERATION_PREDICATES | _INTERFACE_PREDICATES | _ENTITY_PREDICATES | _COMBINATORS
_BOOL_PREDICATES = frozenset(
    {"path_has_numeric_or_uuid_segment", "tls", "service_identified", "version_known"}
)
_STR_PREDICATES = frozenset(
    {"protocol", "graphql_operation_type", "interface_kind", "transport", "entity_kind"}
)
_SUBJECT_PREDICATES = {
    "operation": _OPERATION_PREDICATES,
    "interface": _INTERFACE_PREDICATES,
    "entity": _ENTITY_PREDICATES,
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Outcome(Strict):
    result: Applicability
    because: str = Field(min_length=1, max_length=500)


class Rule(Outcome):
    when: dict[str, Any]

    @field_validator("when")
    @classmethod
    def _check(cls, v: dict[str, Any]) -> dict[str, Any]:
        _validate_predicate(v)
        return v


class ApplicabilitySpec(Strict):
    default: Outcome
    rules: list[Rule] = Field(default_factory=list, max_length=50)


class Reference(Strict):
    framework: str = Field(min_length=1, max_length=100)
    version: str = Field(default="", max_length=50)
    id: str = Field(min_length=1, max_length=100)


class ControlSpec(Strict):
    control_id: str = Field(pattern=r"^[A-Z0-9][A-Z0-9_.-]{1,99}$")
    title: str = Field(min_length=1, max_length=200)
    objective: str = Field(min_length=1, max_length=2000)
    subject: Literal["operation", "interface", "entity"]
    expected_evidence: list[str] = Field(default_factory=list, max_length=20)
    references: list[Reference] = Field(default_factory=list, max_length=20)
    applicability: ApplicabilitySpec
    # Entities only: the object types this control is about. Others are not planned, like an
    # operation is not planned for a control about interfaces. Empty = every type.
    object_types: list[str] = Field(default_factory=list, max_length=20)

    # Interfaces only: web origins, network services or (empty) both.
    interface_kinds: list[Literal["web_origin", "network_service"]] = Field(
        default_factory=list, max_length=2
    )

    def concerns(self, facts: OperationFacts | InterfaceFacts | EntityFacts) -> bool:
        if isinstance(facts, InterfaceFacts):
            return not self.interface_kinds or facts.kind in self.interface_kinds
        if isinstance(facts, EntityFacts):
            return not self.object_types or facts.object_type in self.object_types
        return True

    @model_validator(mode="after")
    def _predicates_fit_subject(self) -> ControlSpec:
        allowed = _SUBJECT_PREDICATES[self.subject]
        if self.object_types and self.subject != "entity":
            raise ValueError(f"control {self.control_id}: object_types needs an entity subject")
        if self.interface_kinds and self.subject != "interface":
            raise ValueError(f"control {self.control_id}: interface_kinds needs an interface")
        for rule in self.applicability.rules:
            wrong = sorted(_predicate_names(rule.when) - allowed - _COMBINATORS)
            if wrong:
                raise ValueError(
                    f"control {self.control_id}: predicate(s) {wrong} do not apply to "
                    f"{self.subject} subjects"
                )
        return self


class PackSpec(Strict):
    schema_version: int
    pack_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    title: str = Field(min_length=1, max_length=200)
    maturity: Literal["experimental", "beta", "stable"]
    description: str = Field(default="", max_length=5000)
    reference_note: str = Field(default="", max_length=2000)
    controls: list[ControlSpec] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def _unique(self) -> PackSpec:
        if self.schema_version != PACK_SCHEMA_VERSION:
            raise ValueError(f"unsupported pack schema_version {self.schema_version}")
        ids = [c.control_id for c in self.controls]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate control_id in pack")
        return self


def _validate_predicate(p: Any, depth: int = 0) -> None:
    if depth > 4:
        raise ValueError("predicate nesting too deep")
    if not isinstance(p, dict) or len(p) != 1:
        raise ValueError("each predicate must be an object with exactly one key")
    ((key, val),) = p.items()
    if key not in _PREDICATES:
        raise ValueError(f"unknown predicate {key!r}")
    if key in ("all", "any"):
        if not isinstance(val, list) or not val:
            raise ValueError(f"{key} needs a non-empty list")
        for item in val:
            _validate_predicate(item, depth + 1)
    elif key in _BOOL_PREDICATES:
        if not isinstance(val, bool):
            raise ValueError(f"{key} must be a boolean")
    elif key in _STR_PREDICATES:
        if not isinstance(val, str):
            raise ValueError(f"{key} must be a string")
    elif not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise ValueError(f"{key} must be a list of strings")
    elif key in ("flag_true", "flag_false"):
        unknown = sorted(set(val) - ENTITY_FLAGS)
        if unknown or not val:
            raise ValueError(f"{key} needs known flag names; unknown: {unknown}")


def _predicate_names(p: dict[str, Any]) -> set[str]:
    ((key, val),) = p.items()
    if key in _COMBINATORS:
        return set().union(*(_predicate_names(x) for x in val))
    return {key}


# ------------------------------------------------------------------ evaluation


@dataclass(frozen=True)
class OperationFacts:
    method: str
    protocol: str
    path: str
    graphql_operation_type: str | None
    parameters: tuple[tuple[str, str], ...]  # (location, name)


@dataclass(frozen=True)
class InterfaceFacts:
    kind: str  # web_origin | network_service
    transport: str  # tcp for web origins
    port: int | None
    service_name: str | None  # None = unknown; web origins: http or https
    tls: bool
    version_known: bool


@dataclass(frozen=True)
class EntityFacts:
    kind: str  # directory_object | cloud_resource
    object_type: str
    flags: tuple[tuple[str, bool | None], ...]  # None = not reported by the collector

    def flag(self, name: str) -> bool | None:
        return dict(self.flags).get(name)


def _matches_entity(key: str, val: Any, f: EntityFacts) -> bool:
    if key == "entity_kind":
        return bool(f.kind == val)
    if key == "object_type_in":
        return f.object_type.lower() in {v.lower() for v in val}
    if key == "flag_true":
        return all(f.flag(name) is True for name in val)
    if key == "flag_false":
        return all(f.flag(name) is False for name in val)
    return False


def _tokens(text: str) -> list[str]:
    return [t.lower() for t in _TOKEN_SPLIT.split(text) if t]


def _matches_interface(key: str, val: Any, f: InterfaceFacts) -> bool:
    if key == "interface_kind":
        return bool(f.kind == val)
    if key == "service_in":
        return f.service_name is not None and f.service_name.lower() in {v.lower() for v in val}
    if key == "port_in":
        return f.port is not None and str(f.port) in {str(v) for v in val}
    if key == "transport":
        return bool(f.transport == val)
    if key == "tls":
        return f.tls is bool(val)
    if key == "service_identified":
        return (f.service_name is not None) is bool(val)
    if key == "version_known":
        return f.version_known is bool(val)
    return False


def _matches(p: dict[str, Any], f: OperationFacts | InterfaceFacts | EntityFacts) -> bool:
    ((key, val),) = p.items()
    if key == "all":
        return all(_matches(x, f) for x in val)
    if key == "any":
        return any(_matches(x, f) for x in val)
    if isinstance(f, InterfaceFacts):
        return _matches_interface(key, val, f)
    if isinstance(f, EntityFacts):
        return _matches_entity(key, val, f)
    if key == "method_in":
        return f.method in {str(m).upper() for m in val}
    if key == "protocol":
        return bool(f.protocol == val)
    if key == "graphql_operation_type":
        return bool(f.graphql_operation_type == val)
    if key == "has_parameter_location":
        return any(loc in val for loc, _ in f.parameters)
    if key == "parameter_name_suffix":
        wanted = {v.lower() for v in val}
        return any(
            (toks := _tokens(name.split(".")[-1])) and toks[-1] in wanted
            for _, name in f.parameters
        )
    if key == "path_keyword":
        wanted = {v.lower() for v in val}
        return any(tok in wanted for seg in f.path.split("/") for tok in _tokens(seg))
    if key == "path_has_numeric_or_uuid_segment":
        found = any(seg.isdigit() or _UUID_RE.match(seg) for seg in f.path.split("/") if seg)
        return found is bool(val)
    return False  # pragma: no cover - validated vocabulary


def evaluate(
    spec: ApplicabilitySpec, facts: OperationFacts | InterfaceFacts | EntityFacts
) -> tuple[Applicability, str]:
    for rule in spec.rules:
        if _matches(rule.when, facts):
            return rule.result, rule.because
    return spec.default.result, spec.default.because


# ------------------------------------------------------------------ loading


def builtin_packs() -> dict[str, bytes]:
    root = resources.files("rtic.methodology").joinpath("packs")
    return {e.name: e.read_bytes() for e in root.iterdir() if e.name.endswith(".json")}


def parse_pack(data: bytes) -> tuple[PackSpec, str, str]:
    """Validate pack bytes. Returns (spec, canonical_json, sha256)."""
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("pack file exceeds 2 MiB")
    raw = json.loads(data.decode("utf-8"))
    spec = PackSpec.model_validate(raw)
    canonical = json.dumps(raw, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return spec, canonical, hashlib.sha256(canonical.encode("utf-8")).hexdigest()
