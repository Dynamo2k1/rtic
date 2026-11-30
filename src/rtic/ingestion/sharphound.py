"""SharpHound JSON adapter (BloodHound collector output, formats v5 and v6).

SharpHound writes one JSON file per object type (``users.json``, ``computers.json``, ...), usually
inside a ZIP. Import the JSON files one by one (or drop them into a watched folder). Each user,
computer, group and domain object becomes an ``EntityObservation`` of kind ``directory_object``.

What RTIC takes, and what it leaves out on purpose:

- **Taken:** the object's identity (SID or GUID, name, domain, distinguished name), the account
  and delegation flags control applicability needs (enabled, SPN present, Kerberos pre-auth not
  required, unconstrained/constrained/resource-based delegation, password flags, adminCount, LAPS,
  domain controller, SID history), SPNs, operating system, functional level and trust attributes.
- **Left out:** ``description`` and every ``*password`` property (administrators routinely store
  passwords there), e-mail, title, home directory and logon script, ACL entries (only counted),
  group members (only counted), sessions, local groups and user rights. RTIC records assessment
  obligations; it does not compute attack paths. Use BloodHound for path analysis.
- **Unknown stays unknown:** a flag the collector did not report is None, never assumed false.
- **Scope:** a computer is classified by its host name; every other object by its domain's DNS
  name. Deleted objects are skipped and counted.

Verified against SharpHound v5 and v6 sample output from BloodHound CE's own test fixtures
(fixtures/third-party/bloodhound-ce/).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    AdapterError,
    AdapterInfo,
    EntityObservation,
    RejectedRow,
    canonical_sha256,
)

INFO = AdapterInfo(
    name="sharphound",
    version="1",
    formats=("SharpHound JSON (users, computers, groups, domains)",),
    supported_versions="SharpHound/BloodHound JSON format versions 5 and 6 (BloodHound CE)",
    provenance_fields=("meta.type", "meta.version", "ObjectIdentifier"),
    redaction="descriptions, password attributes, e-mail, title, home directory, logon script, "
    "ACL entries, members, sessions, local groups and user rights are not stored; names and "
    "distinguished names are scrubbed by the redaction policy",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} objects",
    limitations=(
        "one SharpHound JSON file per import; unzip the collector's archive first",
        "only users, computers, groups and domains are imported; other object types "
        "(GPOs, OUs, containers, certificate services) are refused with a message",
        "group memberships and ACLs are counted, not imported; RTIC does not compute attack paths",
        "a flag the collector did not report stays unknown",
    ),
)

TYPES = {"users": "user", "computers": "computer", "groups": "group", "domains": "domain"}
VERSIONS = (5, 6)
_ID_RE = re.compile(r"^[A-Za-z0-9._{}-]{1,200}$")
_MAX_TEXT = 300
_MAX_LIST = 50

# Boolean properties copied as-is (None when absent or not a boolean).
_FLAGS = {
    "user": (
        "enabled",
        "hasspn",
        "dontreqpreauth",
        "unconstraineddelegation",
        "trustedtoauth",
        "pwdneverexpires",
        "passwordnotreqd",
        "admincount",
        "sensitive",
    ),
    "computer": ("enabled", "unconstraineddelegation", "trustedtoauth", "haslaps"),
    "group": ("admincount",),
    "domain": (),
}
# Well-known privileged groups: domain-relative RIDs and BUILTIN aliases (S-1-5-32-*).
_PRIVILEGED_DOMAIN_RIDS = frozenset({"512", "518", "519", "520", "526", "527"})
_PRIVILEGED_BUILTIN = frozenset({"544", "548", "549", "550", "551"})


def _text(value: Any, limit: int = _MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _when(value: Any) -> str | None:
    """SharpHound timestamps are Unix seconds; 0 and -1 mean never/unknown."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0 or value > 32503680000:
        return None
    return datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")


def _list(value: Any) -> list[Any] | None:
    return value if isinstance(value, list) else None


def _strings(value: Any) -> list[str]:
    return sorted({s for s in (_text(v) for v in (_list(value) or [])) if s})[:_MAX_LIST]


def _privileged_group(object_id: str) -> bool:
    rid = object_id.rsplit("-", 1)[-1]
    if "S-1-5-32-" in object_id.upper():
        return rid in _PRIVILEGED_BUILTIN
    return object_id.upper().startswith("S-1-5-21-") and rid in _PRIVILEGED_DOMAIN_RIDS


def _domain_controller(obj: dict[str, Any]) -> bool | None:
    is_dc = _bool(obj.get("IsDC"))
    if is_dc is not None:
        return is_dc
    primary = _text(obj.get("PrimaryGroupSID"))
    if primary is None:
        return None
    return primary.endswith(("-516", "-521"))  # Domain Controllers, Read-only Domain Controllers


class SharpHoundAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self.notes: list[str] = []

    def parse(self, data: bytes) -> Iterator[EntityObservation | RejectedRow]:
        self.notes = []
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise AdapterError("not valid UTF-8 JSON") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("meta"), dict):
            raise AdapterError("not a SharpHound JSON file: no 'meta' object")
        meta = doc["meta"]
        kind, version = meta.get("type"), meta.get("version")
        if isinstance(version, bool) or version not in VERSIONS:
            raise AdapterError(
                f"SharpHound format version {str(version)[:20]!r} is not supported "
                f"(supported: {', '.join(map(str, VERSIONS))})"
            )
        if kind not in TYPES:
            raise AdapterError(
                f"SharpHound {str(kind)[:40]!r} files are not imported "
                f"(supported: {', '.join(TYPES)})"
            )
        objects = doc.get("data")
        if not isinstance(objects, list):
            raise AdapterError("SharpHound file has no 'data' list")
        if len(objects) > self.max_entries:
            raise AdapterError(f"file has more than {self.max_entries} objects")
        collector = f"SharpHound v{version} {kind}"
        deleted = 0
        for index, obj in enumerate(objects):
            if not isinstance(obj, dict):
                yield RejectedRow(index, "object is not a JSON object")
                continue
            if obj.get("IsDeleted") is True:
                deleted += 1
                continue
            yield self._object(index, obj, TYPES[kind], collector)
        if deleted:
            self.notes.append(f"{deleted} deleted object(s) not imported")
        self.notes.append(
            "ACL entries, group members, sessions and local groups are counted but not imported "
            "(RTIC does not compute attack paths)"
        )

    def _object(
        self, index: int, obj: dict[str, Any], object_type: str, collector: str
    ) -> EntityObservation | RejectedRow:
        props = obj.get("Properties")
        if not isinstance(props, dict):
            return RejectedRow(index, "object has no Properties")
        object_id = obj.get("ObjectIdentifier")
        if not isinstance(object_id, str) or not _ID_RE.match(object_id):
            return RejectedRow(index, "object has no valid ObjectIdentifier")
        domain = _text(props.get("domain"), 253)
        if domain is None:
            return RejectedRow(index, "object has no domain")
        domain = domain.lower()
        name = _text(props.get("name")) or object_id
        warnings: list[str] = []

        attributes: dict[str, bool | None] = {
            flag: _bool(props.get(flag)) for flag in _FLAGS[object_type]
        }
        detail: dict[str, Any] = {
            "object_type": object_type,
            "object_id": object_id.upper(),
            "name": name,
            "domain": domain,
            "distinguished_name": _text(props.get("distinguishedname"), 1000),
            "created": _when(props.get("whencreated")),
        }
        sid_history = _list(props.get("sidhistory"))
        if sid_history is None:
            sid_history = _list(obj.get("HasSIDHistory"))
        aces = _list(obj.get("Aces"))
        detail["acl_entries_counted"] = len(aces) if aces is not None else None

        asset_kind, asset_key, parent = "ad_domain", domain, None
        if object_type in ("user", "computer"):
            delegate_to = _list(obj.get("AllowedToDelegate"))
            attributes["constrained_delegation"] = (
                bool(delegate_to) if delegate_to is not None else None
            )
            attributes["sidhistory"] = bool(sid_history) if sid_history is not None else None
            detail.update(
                {
                    "service_principal_names": _strings(props.get("serviceprincipalnames")),
                    "last_changed": _when(props.get("pwdlastset")),  # pwdLastSet
                    "last_logon": _when(props.get("lastlogontimestamp")),
                    "delegation_targets_counted": len(delegate_to)
                    if delegate_to is not None
                    else None,
                }
            )
        if object_type == "computer":
            allowed_to_act = _list(obj.get("AllowedToAct"))
            attributes["rbcd"] = bool(allowed_to_act) if allowed_to_act is not None else None
            attributes["domain_controller"] = _domain_controller(obj)
            detail["operating_system"] = _text(props.get("operatingsystem"))
            host = name.lower()
            if "@" not in host and "." in host and host.endswith("." + domain):
                asset_kind, asset_key, parent = "host", host, ("ad_domain", domain)
            else:
                warnings.append("computer has no DNS host name; scoped by its domain")
        elif object_type == "group":
            members = _list(obj.get("Members"))
            attributes["privileged_group"] = _privileged_group(object_id)
            detail["members_counted"] = len(members) if members is not None else None
        elif object_type == "domain":
            trusts = _list(obj.get("Trusts"))
            detail["functional_level"] = _text(props.get("functionallevel"), 50)
            if trusts is None:
                attributes["has_trusts"] = None
                attributes["sid_filtering_disabled"] = None
            else:
                rows = [t for t in trusts if isinstance(t, dict)]
                attributes["has_trusts"] = bool(rows)
                filtering = [_bool(t.get("SidFilteringEnabled")) for t in rows]
                attributes["sid_filtering_disabled"] = (
                    None if None in filtering else any(f is False for f in filtering)
                )
                detail["trusts"] = [
                    {
                        "target": _text(t.get("TargetDomainName"), 253),
                        "direction": _text(t.get("TrustDirection"), 30),
                        "type": _text(t.get("TrustType"), 30),
                        "transitive": _bool(t.get("IsTransitive")),
                        "sid_filtering": _bool(t.get("SidFilteringEnabled")),
                    }
                    for t in rows[:_MAX_LIST]
                ]
        detail["attributes"] = attributes
        sha, size = canonical_sha256(obj)
        return EntityObservation(
            index=index,
            source_key=f"sharphound:{object_type}/{object_id.upper()}",
            original_sha256=sha,
            original_size=size,
            kind="directory_object",
            object_type=object_type,
            object_id=object_id.upper(),
            name=name,
            asset_kind=asset_kind,
            asset_key=asset_key,
            attributes=attributes,
            detail=detail,
            parent_asset=parent,
            collector=collector,
            warnings=warnings,
        )
