"""Pure-Python RDAP domain registration and IP ASN/organization lookup."""

from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from .subdomain_recon import extract_base_domain


RDAP_DOMAIN_URL = "https://rdap.org/domain/{domain}"
RDAP_IP_URL = "https://rdap.org/ip/{ip}"
DEFAULT_RDAP_TIMEOUT = 4.0


def _is_public_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
    )


def _vcard_fn(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for entry in vcard[1]:
        if isinstance(entry, list) and len(entry) >= 4 and entry[0] == "fn":
            val = str(entry[3]).strip()
            if val:
                return val
    return None


def _extract_entity_name(entities: list[Any], preferred_roles: tuple[str, ...]) -> str | None:
    for role in preferred_roles:
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = [str(r).lower() for r in (ent.get("roles") or [])]
            if role in roles:
                name = _vcard_fn(ent) or ent.get("handle")
                if name:
                    return str(name).strip()
    return None


def _extract_event_date(events: list[Any], action: str) -> str | None:
    for ev in events:
        if isinstance(ev, dict) and str(ev.get("eventAction", "")).lower() == action:
            date_val = str(ev.get("eventDate") or "").strip()
            if date_val:
                return date_val
    return None


def _query_rdap_json(url: str, timeout: float) -> dict[str, Any] | None:
    try:
        resp = httpx.get(
            url,
            timeout=timeout,
            follow_redirects=True,
            headers={"Accept": "application/rdap+json, application/json"},
        )
        if resp.status_code != 200:
            return None
        payload = resp.json()
        return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def collect_rdap_intelligence(
    hostname: str | None,
    ip_addresses: list[str] | None = None,
    *,
    timeout: float = DEFAULT_RDAP_TIMEOUT,
) -> dict[str, Any]:
    """
    Query public RDAP endpoints for Registrar, domain dates, and IP network/ASN owner.
    Never sends traffic to the target itself and fails gracefully when offline.
    """
    base_domain = extract_base_domain(hostname)
    public_ips = [ip for ip in (ip_addresses or []) if _is_public_ip(ip)]

    result: dict[str, Any] = {
        "domain": base_domain,
        "registrar": None,
        "created_at": None,
        "expires_at": None,
        "ip_queried": public_ips[0] if public_ips else None,
        "network_name": None,
        "organization": None,
        "country": None,
        "cidr": None,
        "status": "skipped",
    }

    effective_timeout = min(max(timeout, 1.0), DEFAULT_RDAP_TIMEOUT)
    queried_any = False
    succeeded_any = False

    if base_domain:
        queried_any = True
        dom_data = _query_rdap_json(RDAP_DOMAIN_URL.format(domain=base_domain), effective_timeout)
        if dom_data:
            succeeded_any = True
            entities = dom_data.get("entities") or []
            events = dom_data.get("events") or []
            result["registrar"] = _extract_entity_name(entities, ("registrar",))
            result["created_at"] = _extract_event_date(events, "registration")
            result["expires_at"] = _extract_event_date(events, "expiration")

    if public_ips:
        queried_any = True
        ip_data = _query_rdap_json(RDAP_IP_URL.format(ip=public_ips[0]), effective_timeout)
        if ip_data:
            succeeded_any = True
            entities = ip_data.get("entities") or []
            result["network_name"] = str(ip_data.get("name") or "").strip() or None
            result["country"] = str(ip_data.get("country") or "").strip() or None
            result["organization"] = (
                _extract_entity_name(entities, ("registrant", "administrative", "technical", "abuse"))
                or result["network_name"]
            )
            cidrs = ip_data.get("cidr0_cidrs") or []
            if isinstance(cidrs, list) and cidrs and isinstance(cidrs[0], dict):
                prefix = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix")
                length = cidrs[0].get("length")
                if prefix and length is not None:
                    result["cidr"] = f"{prefix}/{length}"

    if not queried_any:
        result["status"] = "not_applicable"
    elif succeeded_any:
        result["status"] = "completed"
    else:
        result["status"] = "unavailable"

    return result
