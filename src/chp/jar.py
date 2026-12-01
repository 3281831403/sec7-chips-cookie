"""CHIPS: partitioned cookies, per-partition quota and eviction.

A write walks four ordered stages: the Set-Cookie string is parsed, the row is
checked against the partitioning rules, the partition quota is consulted, and
the row is stored or replaced in place.  Reads are confined to one partition
and every refusal returns the state untouched.
"""

from __future__ import annotations

COOKIE_ATTRS = ("secure", "httponly", "partitioned", "samesite", "max-age", "path")
SAME_SITE = ("strict", "lax", "none")
MAX_PER_PARTITION = 8
SESSION_TTL = 3600
DEFAULT_PATH = "/"
NAME_CHARS = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~"
)


def _valid_host(host):
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-" for ch in label):
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def _norm_origin(value):
    if not isinstance(value, str):
        raise ValueError("invalid origin")
    scheme, sep, rest = value.strip().partition("://")
    if not sep or scheme.lower() != "https" or not rest:
        raise ValueError("invalid origin")
    if "?" in rest or "#" in rest:
        raise ValueError("invalid origin")
    authority = rest.split("/", 1)[0]
    if "@" in authority:
        raise ValueError("invalid origin")
    host, colon, port = authority.partition(":")
    host = host.strip(".").lower()
    if not _valid_host(host):
        raise ValueError("invalid origin")
    if not colon:
        return "https://" + host
    if not (port.isascii() and port.isdigit()):
        raise ValueError("invalid origin")
    number = int(port)
    if not 0 < number < 65536:
        raise ValueError("invalid origin")
    if number == 443:
        return "https://" + host
    return "https://" + host + ":" + str(number)


def _check_name(value):
    if not 1 <= len(value) <= 32 or any(ch not in NAME_CHARS for ch in value):
        raise ValueError("invalid cookie name")
    return value


def _check_value(value):
    if len(value) > 256:
        raise ValueError("invalid cookie value")
    for ch in value:
        if ch in ";, \t\r\n" or ord(ch) < 0x20 or ord(ch) > 0x7E:
            raise ValueError("invalid cookie value")
    return value


def parse_set_cookie(raw):
    """Parse one Set-Cookie line into a normalised row."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid cookie")
    parts = raw.split(";")
    head, sep, tail = parts[0].partition("=")
    if not sep:
        raise ValueError("invalid cookie")
    name = _check_name(head.strip())
    value = _check_value(tail.strip())
    seen = {}
    warnings = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        attr, sep2, val = part.partition("=")
        attr = attr.strip().lower()
        if not attr:
            raise ValueError("invalid cookie")
        if attr in seen:
            warnings.append("duplicate:" + attr)
            continue
        seen[attr] = val.strip() if sep2 else ""
        if attr not in COOKIE_ATTRS:
            warnings.append("unknown:" + attr)
    same_site = "lax"
    if "samesite" in seen:
        text = seen["samesite"].lower()
        if text in SAME_SITE:
            same_site = text
        else:
            warnings.append("samesite-invalid")
    max_age = None
    if "max-age" in seen:
        text = seen["max-age"]
        if text.isascii() and text.isdigit():
            max_age = int(text)
        elif (
            len(text) > 1
            and text[0] == "-"
            and text[1:].isascii()
            and text[1:].isdigit()
        ):
            max_age = -int(text[1:])
        else:
            warnings.append("max-age-invalid")
    path = (seen.get("path") or DEFAULT_PATH).strip() or DEFAULT_PATH
    if not path.startswith("/"):
        raise ValueError("invalid cookie path")
    return {
        "name": name,
        "value": value,
        "secure": "secure" in seen,
        "http_only": "httponly" in seen,
        "partitioned": "partitioned" in seen,
        "same_site": same_site,
        "max_age": max_age,
        "path": path,
        "warnings": sorted(set(warnings)),
    }


def partition_key(top_site, ancestors=()):
    """Build ``<top>|<ancestor>,<ancestor>`` from normalised https origins."""
    top = _norm_origin(top_site)
    chain = []
    for item in ancestors or ():
        origin = _norm_origin(str(item).strip())
        if origin not in chain:
            chain.append(origin)
    return top + "|" + ",".join(chain)


def _is_stale(deadline, now):
    return now > deadline


def _check_state(state):
    if not isinstance(state, dict) or not isinstance(state.get("partitions"), dict):
        raise ValueError("invalid state")
    for rows in state["partitions"].values():
        if not isinstance(rows, list):
            raise ValueError("invalid state")
        for row in rows:
            if not isinstance(row, dict) or "name" not in row or "expires_at" not in row:
                raise ValueError("invalid state")


def _copy(state):
    return {
        "partitions": {
            key: [dict(row) for row in rows] for key, rows in state["partitions"].items()
        }
    }


def store(state, cookie, key, now):
    """Store or replace one cookie inside a single partition."""
    _check_state(state)
    if not isinstance(key, str) or "|" not in key:
        raise ValueError("invalid partition")
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    parsed = parse_set_cookie(cookie) if isinstance(cookie, str) else dict(cookie)
    if parsed["partitioned"]:
        if not parsed["secure"]:
            return {"state": _copy(state), "codes": ["partition-requires-secure"]}
        if parsed["same_site"] != "none":
            return {"state": _copy(state), "codes": ["partition-requires-none"]}
    lifetime = SESSION_TTL if parsed["max_age"] is None else parsed["max_age"]
    if lifetime <= 0:
        return {"state": _copy(state), "codes": ["already-expired"]}
    fresh = dict(parsed)
    fresh["expires_at"] = now + lifetime
    new = _copy(state)
    bucket = new["partitions"].setdefault(key, [])
    for index, row in enumerate(bucket):
        if row["name"] == fresh["name"]:
            bucket[index] = fresh
            return {"state": new, "codes": []}
    if len(bucket) >= MAX_PER_PARTITION:
        return {"state": _copy(state), "codes": ["quota-exceeded"]}
    bucket.append(fresh)
    return {"state": new, "codes": []}


def read(state, key, name, now):
    """Read one cookie from one partition only; stale rows are invisible."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    for row in state["partitions"].get(key, ()):
        if row["name"] != name:
            continue
        if _is_stale(row["expires_at"], now):
            return {"value": None, "codes": ["not-found"]}
        return {"value": row["value"], "codes": []}
    return {"value": None, "codes": ["not-found"]}


def evict(state, now):
    """Drop stale rows and empty partitions; repeat calls remove nothing."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    new = _copy(state)
    removed = []
    for key in sorted(new["partitions"]):
        kept = []
        for row in new["partitions"][key]:
            if _is_stale(row["expires_at"], now):
                removed.append(key + "|" + row["name"])
            else:
                kept.append(row)
        if kept:
            new["partitions"][key] = kept
        else:
            del new["partitions"][key]
    return {"state": new, "removed": tuple(sorted(removed))}


def summary(state):
    """Count partitions and rows per partition."""
    _check_state(state)
    by_partition = {key: len(rows) for key, rows in state["partitions"].items()}
    return {
        "partitions": len(by_partition),
        "cookies": sum(by_partition.values()),
        "by_partition": {key: by_partition[key] for key in sorted(by_partition)},
    }


def quota(state, key):
    """Return the number of free slots left in one partition."""
    _check_state(state)
    return MAX_PER_PARTITION - len(state["partitions"].get(key, ()))