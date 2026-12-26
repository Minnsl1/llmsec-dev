"""
OSV advisory lookup and classification for the Ollama server version.

The only data sent to OSV is the Ollama version string (with the fixed package
name). No credential, host name or model name is ever included.
"""
from __future__ import annotations

import re
from urllib.parse import quote

import requests

from ollama_scan.modules import target

OSV_API = "https://api.osv.dev/v1/query"
PACKAGE = "github.com/ollama/ollama"

AFFECTED = "AFFECTED"
UNVERIFIED = "UNVERIFIED"
NOT_ASSESSED = target.NOT_ASSESSED
MALFORMED_NOTE = "malformed advisory data"
NO_EVENTS_NOTE = "range has no events"
BAD_VERSION_NOTE = "range has an unparseable version — verify against the upstream advisory"
UNVERIFIED_NOTE = (
    "affects all versions per Go vuln DB; no fixed version recorded — verify against the upstream advisory"
)
_OPEN_RANGE_NOTE = "affected range has no fixed version recorded — verify against the upstream advisory"

SEVERITY_ORDER = ("MEDIUM", "HIGH", "CRITICAL")  # MEDIUM is the floor for an AFFECTED advisory


class CveLookupError(Exception):
    """OSV could not be consulted, so the CVE check was not assessed."""


_VERSION_RE = re.compile(r"v?([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})([-+][0-9A-Za-z.+-]{1,64})?")
_RANGE_VERSION_RE = re.compile(r"v?[0-9]{1,9}(\.[0-9]{1,9}){0,2}([-+][0-9A-Za-z.+-]{1,64})?")
MAX_PAGES = 10


def _has_unusable_version(events: list[dict]) -> bool:
    """True if a boundary in the range cannot be compared (it would read as 0.0.0 and drop the advisory)."""
    return any(
        not _RANGE_VERSION_RE.fullmatch(value)
        for event in events
        for key, value in event.items()
        if key in ("introduced", "fixed", "last_affected")
    )


def _require_version(version: str) -> None:
    """
    Refuse a version that cannot be compared with advisory ranges. Unreadable
    parts would compare as 0 and match every range, and the text comes from the
    target, so it is also never sent to OSV.
    """
    match = _VERSION_RE.fullmatch(version) if isinstance(version, str) else None
    if not match:
        shown = repr(version)
        if len(shown) > 80:
            shown = shown[:77] + "..."
        raise CveLookupError(f"version string not parseable: {shown}")
    if all(int(part) == 0 for part in match.groups()[:3]):
        raise CveLookupError(f"version {version!r} is a placeholder, not a release")


def _version_key(version: str) -> tuple:
    """Sortable key for ``X.Y.Z[-pre]``; a pre-release sorts before its release."""
    core, _, pre = str(version).lstrip("v").split("+", 1)[0].partition("-")
    numbers = [int(part) if part.isdigit() else 0 for part in core.split(".")]
    numbers += [0] * (3 - len(numbers))
    return (tuple(numbers[:3]), 0 if pre else 1, pre)


def _range_status(events: list[dict], version: str) -> str | None:
    """AFFECTED, UNVERIFIED or None (not affected) for one OSV range."""
    current = _version_key(version)
    start = None  # set while inside an "introduced" interval that contains the version
    for event in events:
        if "introduced" in event:
            introduced = event["introduced"]
            if introduced == "0" or current >= _version_key(introduced):
                start = introduced
        elif start is not None and "fixed" in event:
            if current < _version_key(event["fixed"]):
                return AFFECTED
            start = None
        elif start is not None and "last_affected" in event:
            if current <= _version_key(event["last_affected"]):
                return AFFECTED
            start = None
    return UNVERIFIED if start is not None else None


def classify(vuln: dict, version: str) -> tuple[str, str] | None:
    """``(status, note)`` for one advisory, or None when the version is not affected."""
    if vuln.get("withdrawn"):
        return None
    statuses: list[tuple[str, str]] = []
    saw_range = False
    for affected in vuln.get("affected") or []:
        package = affected.get("package", {})
        if not isinstance(package, dict) or package.get("name") != PACKAGE:
            continue
        for rng in affected.get("ranges") or []:
            if rng.get("type") == "GIT":
                continue
            saw_range = True
            events = rng.get("events") or []
            if not any("introduced" in e for e in events):
                statuses.append((UNVERIFIED, NO_EVENTS_NOTE))
                continue
            if _has_unusable_version(events):
                statuses.append((UNVERIFIED, BAD_VERSION_NOTE))
                continue
            status = _range_status(events, version)
            if status == AFFECTED:
                return AFFECTED, "version is inside the affected range"
            if status:
                all_versions = any(e.get("introduced") == "0" for e in events)
                statuses.append((status, UNVERIFIED_NOTE if all_versions else _OPEN_RANGE_NOTE))
    if statuses:
        return statuses[0]
    if saw_range:
        return None
    # OSV matched the version but published no usable range: do not claim either way.
    return UNVERIFIED, "no version range recorded — verify against the upstream advisory"


# CVSS v3.x base score (FIRST specification, section 7.1).
_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss3_base_score(vector: str) -> float | None:
    """Base score from a ``CVSS:3.x/...`` vector, or None if it cannot be read."""
    if not str(vector).startswith("CVSS:3"):
        return None
    try:
        metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = metrics["S"] == "C"
        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[metrics["PR"]]
        w = {name: table[metrics[name]] for name, table in _WEIGHTS.items()}
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    total = impact + 8.22 * w["AV"] * w["AC"] * privileges * w["UI"]
    scaled = int(round(min(1.08 * total if changed else total, 10) * 100000))
    return scaled / 100000 if scaled % 10000 == 0 else (scaled // 10000 + 1) / 10


def _database_severity(vuln: dict) -> str | None:
    """LOW / MEDIUM / HIGH / CRITICAL from the CVSS v3 vector or database rating; None if neither is readable."""
    for entry in vuln.get("severity") or []:
        score = cvss3_base_score(entry.get("score", ""))
        if score is not None:
            return "CRITICAL" if score >= 9.0 else "HIGH" if score >= 7.0 else "MEDIUM" if score >= 4.0 else "LOW"
    rating = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    rating = "MEDIUM" if rating == "MODERATE" else rating
    return rating if rating in ("LOW", *SEVERITY_ORDER) else None


def _counted_severity(status: str, database: str | None) -> str | None:
    """
    The severity this scan counts an advisory as: an AFFECTED one at its database
    rating but at least MEDIUM, an UNVERIFIED one as LOW, an unread one not at all.
    """
    if status == AFFECTED:
        return database if database in SEVERITY_ORDER else "MEDIUM"
    return "LOW" if status == UNVERIFIED else None


def _is_list_of(value, kind: type) -> bool:
    return value is None or (isinstance(value, list) and all(isinstance(item, kind) for item in value))


def _is_malformed(vuln: dict) -> bool:
    """
    Defects confined to one advisory: it is reported as not assessed and the
    others are still evaluated.
    """
    if any(0xD800 <= ord(c) <= 0xDFFF for c in vuln["id"]):
        return True
    for affected in vuln.get("affected") or []:
        if "package" in affected and not isinstance(affected["package"], dict):
            return True
        for rng in affected.get("ranges") or []:
            if rng.get("type") != "GIT" and not all(
                    value.isascii() for event in rng.get("events") or [] for value in event.values()):
                return True
    return False


def _require_shape(vuln: dict) -> None:
    """Refuse an advisory we would misread; skipping it would shorten the list."""
    ok = (
        isinstance(vuln.get("id"), str)
        and isinstance(vuln.get("summary") or "", str)
        and isinstance(vuln.get("database_specific") or {}, dict)
        and _is_list_of(vuln.get("aliases"), str)
        and _is_list_of(vuln.get("severity"), dict)
        and _is_list_of(vuln.get("affected"), dict)
    )
    for affected in (vuln.get("affected") or []) if ok else []:
        ok = ok and _is_list_of(affected.get("ranges"), dict)
        for rng in (affected.get("ranges") or []) if ok else []:
            events = rng.get("events")
            ok = ok and _is_list_of(events, dict) and all(
                isinstance(value, str) and len(value) <= 128 for event in events or [] for value in event.values())
    if not ok:
        raise CveLookupError("OSV lookup failed: malformed advisory in the response")


def _fetch_page(payload: dict) -> dict:
    try:
        # No netrc, and no redirects (following one would read netrc again). Environment proxies apply.
        response = target.send(requests.post, OSV_API, json=payload, timeout=10, auth=target.NO_NETRC, allow_redirects=False)
    except requests.Timeout:
        raise CveLookupError("OSV lookup timed out") from None
    except requests.RequestException:
        raise CveLookupError("OSV lookup failed: api.osv.dev unreachable") from None
    if response.status_code != 200:
        raise CveLookupError(f"OSV lookup failed: HTTP {response.status_code}")
    data, why = target.safe_json(response)
    if (why or not isinstance(data, dict)
            or (data and not {"vulns", "next_page_token"} & data.keys())
            or not _is_list_of(data.get("vulns"), dict)
            or not isinstance(data.get("next_page_token") or "", str)):
        raise CveLookupError("OSV lookup failed: unreadable response")
    return data


def lookup(version: str) -> list[dict]:
    """
    Advisories that apply, or may apply, to ``version``. Raises
    :class:`CveLookupError` when OSV cannot be consulted or answers with
    anything incomplete, so a failed lookup is never a short or empty list.
    """
    _require_version(version)
    payload = {"version": version, "package": {"name": PACKAGE, "ecosystem": "Go"}}
    vulns: list[dict] = []
    for _ in range(MAX_PAGES):
        data = _fetch_page(payload)
        vulns += data.get("vulns") or []
        token = data.get("next_page_token")
        if not token:
            break
        payload = {**payload, "page_token": token}
    else:
        raise CveLookupError(f"OSV lookup failed: more than {MAX_PAGES} result pages")

    out: list[dict] = []
    for vuln in vulns:
        _require_shape(vuln)
        if _is_malformed(vuln):
            try:
                result = classify(vuln, version)
            except ValueError:
                result = None
            # A match found in a sound entry stands; a bad id cannot be cited, so it does not.
            if not result or result[0] != AFFECTED or target.clean(vuln["id"]) != vuln["id"]:
                if vuln.get("withdrawn"):
                    continue
                result = NOT_ASSESSED, MALFORMED_NOTE
        else:
            result = classify(vuln, version)
        if not result:
            continue
        status, note = result
        vid = target.clean(vuln["id"])
        database = _database_severity(vuln)
        out.append({
            "id": vid,
            "status": status,
            "note": note,
            "severity": _counted_severity(status, database),
            "database_severity": database,
            "summary": vuln.get("summary") or "No summary available",
            "aliases": vuln.get("aliases") or [],
            "url": f"https://osv.dev/vulnerability/{quote(vid, safe='-._')}",
        })
    out.sort(key=lambda a: (AFFECTED, UNVERIFIED, NOT_ASSESSED).index(a["status"]))
    return out
