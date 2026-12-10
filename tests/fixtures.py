"""Response builders on documentation names, checked against ``contract/openapi.json``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CONTRACT = Path(__file__).resolve().parent.parent / "contract" / "openapi.json"
OPENAPI: dict[str, Any] = json.loads(CONTRACT.read_text())
SCHEMAS: dict[str, Any] = OPENAPI["components"]["schemas"]

_TYPES: dict[str, Any] = {
    "string": str,
    "integer": int,
    "boolean": bool,
    "array": list,
    "object": dict,
    "number": (int, float),
}


def validate(schema: dict[str, Any], value: Any, where: str = "$") -> list[str]:
    """Problems of ``value`` against an OpenAPI ``schema`` (required keys, unknown keys, types)."""
    if "$ref" in schema:
        return validate(SCHEMAS[schema["$ref"].rsplit("/", 1)[1]], value, where)
    if "allOf" in schema:
        if value is None and schema.get("nullable"):
            return []
        return [p for part in schema["allOf"] for p in validate(part, value, where)]
    if value is None:
        return [] if schema.get("nullable") else [f"{where}: null not allowed"]
    kind = schema.get("type")
    if kind is None:
        return []
    expected: Any = _TYPES[kind]
    if not isinstance(value, expected) or (kind == "integer" and isinstance(value, bool)):
        return [f"{where}: expected {kind}, got {type(value).__name__}"]
    problems: list[str] = []
    if kind == "array":
        for i, item in enumerate(value):
            problems += validate(schema.get("items", {}), item, f"{where}[{i}]")
    if kind == "object":
        props = schema.get("properties", {})
        problems += [f"{where}.{k}: missing" for k in schema.get("required", []) if k not in value]
        problems += [f"{where}.{k}: not in the schema" for k in value if k not in props]
        for key, sub in props.items():
            if key in value:
                problems += validate(sub, value[key], f"{where}.{key}")
    return problems


def checked(schema_name: str, body: dict[str, Any]) -> dict[str, Any]:
    """Return ``body`` after asserting it matches the named response schema."""
    problems = validate({"$ref": f"#/components/schemas/{schema_name}"}, body)
    assert not problems, problems
    return body


def meta(**over: Any) -> dict[str, Any]:
    """A full ``ResultMeta`` for one charged unit."""
    base: dict[str, Any] = {
        "query": "example.com",
        "query_type": "lookup",
        "returned_count": 0,
        "truncated": False,
        "next_cursor": None,
        "total_or_estimated_count": None,
        "count_is_estimate": False,
        "last_checked": "2026-12-01T10:00:00Z",
        "provider_context": None,
        "request_id": "req_fixture",
        "elapsed_ms": 12,
        "status": None,
        "mail_posture": None,
        "units_charged": 1,
    }
    base.update(over)
    return base


def hostname_meta(**over: Any) -> dict[str, Any]:
    """A full ``HostnameResultMeta``."""
    base = meta(**over)
    base.setdefault("units_to_complete", 0)
    base.setdefault("units_remaining", None)
    base.setdefault("related", None)
    return base


def hostname_row(name: str, **over: Any) -> dict[str, Any]:
    """A ``HostnameMatch``."""
    row: dict[str, Any] = {
        "name": name,
        "value": "",
        "type": "",
        "apex": "example.com",
        "last_observed": "2026-11-30T08:00:00Z",
        "first_observed": "2026-01-02T00:00:00Z",
        "seen_as": ["owner"],
    }
    row.update(over)
    return row


def hostnames_body(
    count: int,
    *,
    start: int = 0,
    total: int | None = None,
    next_cursor: str | None = None,
    **meta_over: Any,
) -> dict[str, Any]:
    """A ``HostnameSearchResult`` with ``count`` rows ``h<start>.example.com``."""
    rows = [hostname_row(f"h{start + i}.example.com") for i in range(count)]
    m = hostname_meta(
        query="example.com",
        query_type="hostnames",
        returned_count=count,
        truncated=next_cursor is not None,
        next_cursor=next_cursor,
        total_or_estimated_count=total if total is not None else count,
        **meta_over,
    )
    return checked("HostnameSearchResult", {"meta": m, "matches": rows})


def dns_record(rtype: str, name: str, value: str, **over: Any) -> dict[str, Any]:
    """A ``DnsRecord``."""
    row: dict[str, Any] = {
        "type": rtype,
        "name": name,
        "value": value,
        "ttl": 300,
        "last_observed": "2026-11-30T08:00:00Z",
        "priority": None,
        "countries": ["US", "DE"],
    }
    row.update(over)
    return row


def mail_posture(**over: Any) -> dict[str, Any]:
    """A ``MailPosture``."""
    base: dict[str, Any] = {
        "spf_present": True,
        "spf_all": "-all",
        "spf_lookups": 1,
        "dmarc_present": True,
        "dmarc_policy": "reject",
        "dmarc_pct": "",
        "dkim_selectors": ["s1", "s2"],
        "mta_sts": False,
        "tls_rpt": True,
        "caa": [{"tag": "issue", "value": "ca.example.net"}],
        "routes": [
            {"host": "mx1.example.com", "preference": 10},
            {"host": "mx2.example.com", "preference": 20},
        ],
    }
    base.update(over)
    return base


def dns_body(
    name: str, records: list[dict[str, Any]], *, posture: bool = True, **meta_over: Any
) -> dict[str, Any]:
    """A ``DomainLookupResult``."""
    m = meta(
        query=name,
        query_type="dns",
        returned_count=len(records),
        mail_posture=mail_posture() if posture and records else None,
        **meta_over,
    )
    apex = ".".join(name.split(".")[-2:]) if records else None
    return checked("DomainLookupResult", {"meta": m, "records": records, "apex": apex})


def dns_body_with_posture(
    name: str, records: list[dict[str, Any]], posture: dict[str, Any]
) -> dict[str, Any]:
    """A ``DomainLookupResult`` whose mail posture may have keys the snapshot contract lacks
    (``checked``); the rest is validated against the contract first."""
    body = dns_body(name, records, posture=False)
    body["meta"] = meta(
        query=name, query_type="dns", returned_count=len(records), mail_posture=posture
    )
    return body


def standard_dns(name: str = "example.com") -> dict[str, Any]:
    """A small realistic record set for a registrable domain."""
    records = [
        dns_record("A", name, "203.0.113.7"),
        dns_record("MX", name, "mx1.example.com", priority=10),
        dns_record("MX", name, "mx2.example.com", priority=20),
        dns_record("NS", name, "ns1.example.com"),
        dns_record("TXT", name, "v=spf1 include:_spf.example.net -all"),
    ]
    return dns_body(name, records)


def name_match(name: str, value: str = "", **over: Any) -> dict[str, Any]:
    """A ``NameMatch``."""
    row: dict[str, Any] = {
        "name": name,
        "value": value,
        "type": "TXT",
        "apex": "example.com",
        "last_observed": "2026-11-30T08:00:00Z",
        "first_observed": None,
    }
    row.update(over)
    return row


def search_body(
    rows: list[dict[str, Any]], *, next_cursor: str | None = None, **meta_over: Any
) -> dict[str, Any]:
    """A ``NameSearchResult``."""
    m = meta(
        returned_count=len(rows), next_cursor=next_cursor, truncated=bool(next_cursor), **meta_over
    )
    return checked("NameSearchResult", {"meta": m, "matches": rows})


def reverse_body(
    hostnames: list[str], *, next_cursor: str | None = None, **meta_over: Any
) -> dict[str, Any]:
    """A ``ReverseIpResult``."""
    rows = [
        {
            "hostname": h,
            "apex": ".".join(h.split(".")[-2:]),
            "last_observed": "2026-11-30T08:00:00Z",
            "context": None,
        }
        for h in hostnames
    ]
    m = meta(
        returned_count=len(rows), next_cursor=next_cursor, truncated=bool(next_cursor), **meta_over
    )
    return checked("ReverseIpResult", {"meta": m, "matches": rows})


def evidence(kind: str, key: str, n_apexes: int, **over: Any) -> dict[str, Any]:
    """A ``RelatedEvidence``."""
    row: dict[str, Any] = {
        "kind": kind,
        "key": key,
        "n_apexes": n_apexes,
        "provider": None,
        "provider_name": None,
        "category": None,
        "description": None,
        "note": "",
    }
    row.update(over)
    return row


def signal(
    kind: str, key: str, n_apexes: int, status: str, cls: str, **over: Any
) -> dict[str, Any]:
    """A ``SeedSignal``."""
    row: dict[str, Any] = {
        "kind": kind,
        "key": key,
        "n_apexes": n_apexes,
        "status": status,
        "provider": None,
        "provider_name": None,
        "category": None,
        "description": None,
        "note": "",
        "reasons": [{"code": "shared_value", "text": f"{n_apexes} domains publish this value."}],
        "class": cls,
    }
    row.update(over)
    return row


def related_match(apex: str, cls: str, band: str, kinds: list[str], text: str) -> dict[str, Any]:
    """A ``RelatedMatch``."""
    return {
        "apex": apex,
        "score": 90,
        "band": band,
        "kinds": kinds,
        "evidence": [evidence(kinds[0], "ns1.example.com", 12)],
        "class": cls,
        "reasons": [{"code": "owned_value", "text": text}],
    }


def related_body(
    matches: list[dict[str, Any]],
    signals: list[dict[str, Any]],
    *,
    seed_value: str = "example.com",
    next_cursor: str | None = None,
    shared_provider: str | None = None,
    units: int | None = None,
    **meta_over: Any,
) -> dict[str, Any]:
    """A ``RelatedResult``; by default charged 1 unit plus 1 per used signal, at most 8."""
    if units is None:
        units = min(8, 1 + sum(1 for sig in signals if sig["status"] == "used"))
    m = meta(
        query=seed_value,
        returned_count=len(matches),
        next_cursor=next_cursor,
        truncated=bool(next_cursor),
        units_charged=units,
        **meta_over,
    )
    seed = {
        "kind": "domain",
        "value": seed_value,
        "signals": signals,
        "shared_provider": shared_provider,
        "shared_provider_name": shared_provider,
    }
    return checked("RelatedResult", {"meta": m, "seed": seed, "matches": matches})


def expansion_body(
    kind: str, key: str, apexes: list[str], status: str = "used", **meta_over: Any
) -> dict[str, Any]:
    """A ``RelatedExpansion``."""
    m = meta(returned_count=len(apexes), **meta_over)
    return checked(
        "RelatedExpansion",
        {
            "meta": m,
            "kind": kind,
            "key": key,
            "status": status,
            "n_apexes": len(apexes),
            "apexes": apexes,
        },
    )


def find_domains_body(
    own: list[dict[str, Any]],
    same: list[dict[str, Any]],
    *,
    own_cursor: str | None = None,
    same_cursor: str | None = None,
    own_status: str = "available",
    same_status: str = "available",
    own_error: str | None = None,
    same_error: str | None = None,
) -> dict[str, Any]:
    """A ``FindDomainsResult``."""
    return checked(
        "FindDomainsResult",
        {
            "meta": meta(),
            "own_names": own,
            "same_name_domains": same,
            "own_next_cursor": own_cursor,
            "own_truncated": own_cursor is not None,
            "own_status": own_status,
            "own_error_code": own_error,
            "same_name_next_cursor": same_cursor,
            "same_name_truncated": same_cursor is not None,
            "same_name_status": same_status,
            "same_name_error_code": same_error,
        },
    )


def candidate(apex: str) -> dict[str, Any]:
    """A ``FindDomainCandidate``."""
    return {"apex": apex, "source": "same_name", "relation": "same_label", "match_class": "review"}


def investigation(inv_id: str, name: str, **over: Any) -> dict[str, Any]:
    """An ``InvestigationSummary``."""
    row: dict[str, Any] = {
        "id": inv_id,
        "name": name,
        "description": "Example scope work",
        "seed": "example.com",
        "seed_kind": "domain",
        "archived": False,
        "created": "2026-10-01T09:00:00Z",
        "updated": "2026-11-20T09:00:00Z",
        "last_refreshed": "2026-11-20T09:00:00Z",
        "counts": {"subject": 3, "review": 12, "infrastructure": 4, "dismissed": 1},
    }
    row.update(over)
    return row


def page_meta(**over: Any) -> dict[str, Any]:
    """An ``InvestigationPageMeta`` (free)."""
    base: dict[str, Any] = {
        "returned_count": 0,
        "truncated": False,
        "next_cursor": None,
        "request_id": "req_inv",
        "units_charged": 0,
    }
    base.update(over)
    return base


def investigations_body(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """An ``InvestigationList``."""
    return checked(
        "InvestigationList",
        {"meta": page_meta(returned_count=len(rows)), "investigations": rows},
    )


def item(value: str, cls: str = "subject", itype: str = "domain", **over: Any) -> dict[str, Any]:
    """An ``InvestigationItem``."""
    row: dict[str, Any] = {
        "item": value,
        "type": itype,
        "value_kind": "",
        "class": cls,
        "proposed_class": cls,
        "set_by": "you",
        "reasons": ["Shares a verification token with the seed."],
        "reason_codes": ["account_secret"],
        "score": 80,
        "shared": [{"kind": "verify_token", "key": "token-1", "n_apexes": 2}],
        "found_via": [{"type": "domain", "value_kind": "", "value": "example.com"}],
        "evidence_status": "present",
        "first_found": "2026-10-01T09:00:00Z",
        "last_confirmed": "2026-11-20T09:00:00Z",
    }
    row.update(over)
    return row


def investigation_body(
    inv_id: str, items: list[dict[str, Any]], **meta_over: Any
) -> dict[str, Any]:
    """An ``InvestigationDetail``."""
    return checked(
        "InvestigationDetail",
        {
            "meta": page_meta(returned_count=len(items), **meta_over),
            "investigation": investigation(inv_id, "Example investigation"),
            "items": items,
        },
    )
