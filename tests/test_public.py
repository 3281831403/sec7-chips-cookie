"""Public smoke tests for the CHIPS partitioned cookie jar."""

from __future__ import annotations

import pytest

from chp import evict, parse_set_cookie, partition_key, quota, read, store, summary

KEY_A = "https://top.example|https://a.example"
KEY_B = "https://top.example|https://b.example"


def _state():
    return {"partitions": {}}


def test_set_cookie_line_is_normalised() -> None:
    cookie = parse_set_cookie("sid=abc123; Path=/app; Secure; Partitioned; SameSite=None; Max-Age=600")
    assert cookie == {
        "name": "sid",
        "value": "abc123",
        "secure": True,
        "http_only": False,
        "partitioned": True,
        "same_site": "none",
        "max_age": 600,
        "path": "/app",
        "warnings": [],
    }
    other = parse_set_cookie("sid=abc; SameSite=weird; Max-Age=x; zz=1")
    assert other["same_site"] == "lax"
    assert other["max_age"] is None
    assert other["warnings"] == ["max-age-invalid", "samesite-invalid", "unknown:zz"]
    duplicate = parse_set_cookie("sid=abc; Secure; secure; Partitioned")
    assert duplicate["secure"] is True
    assert duplicate["warnings"] == ["duplicate:secure"]


def test_partition_key_normalises_the_ancestor_chain() -> None:
    key = partition_key(
        "HTTPS://Top.Example:443/",
        ["HTTPS://A.Example:443", "https://a.example", "https://b.example:8443"],
    )
    assert key == "https://top.example|https://a.example,https://b.example:8443"
    assert partition_key("https://top.example") == "https://top.example|"
    with pytest.raises(ValueError):
        partition_key("http://top.example")


def test_store_enforces_the_partitioning_rules() -> None:
    state = _state()
    insecure = store(state, "sid=abc; Partitioned; SameSite=None; Max-Age=600", KEY_A, 1000)
    assert insecure["codes"] == ["partition-requires-secure"]
    assert insecure["state"] == state
    lax = store(state, "sid=abc; Secure; Partitioned; Max-Age=600", KEY_A, 1000)
    assert lax["codes"] == ["partition-requires-none"]
    assert lax["state"] == state
    dead = store(state, "sid=abc; Secure; Partitioned; SameSite=None; Max-Age=0", KEY_A, 1000)
    assert dead["codes"] == ["already-expired"]
    session = store(state, "sid=abc; Secure; Partitioned; SameSite=None", KEY_A, 1000)
    assert session["codes"] == []
    assert session["state"]["partitions"][KEY_A][0]["expires_at"] == 4600
    ok = store(state, "sid=abc; Secure; Partitioned; SameSite=None; Max-Age=600", KEY_A, 1000)
    assert ok["codes"] == []
    assert ok["state"]["partitions"][KEY_A][0]["expires_at"] == 1600


def test_read_stays_inside_one_partition() -> None:
    state = _state()
    state = store(state, "sid=alpha; Secure; Partitioned; SameSite=None; Max-Age=600", KEY_A, 1000)["state"]
    state = store(state, "sid=beta; Secure; Partitioned; SameSite=None; Max-Age=600", KEY_B, 1000)["state"]
    assert read(state, KEY_A, "sid", 1000) == {"value": "alpha", "codes": []}
    assert read(state, KEY_B, "sid", 1000) == {"value": "beta", "codes": []}
    assert read(state, "https://other.example|", "sid", 1000) == {"value": None, "codes": ["not-found"]}
    assert read(state, KEY_A, "sid", 1601) == {"value": None, "codes": ["not-found"]}


def test_quota_replace_and_eviction() -> None:
    state = _state()
    for index in range(8):
        step = store(state, f"c{index}=v{index}; Secure; Partitioned; SameSite=None; Max-Age=600", KEY_A, 1000)
        assert step["codes"] == []
        state = step["state"]
    assert quota(state, KEY_A) == 0
    full = store(state, "extra=1; Secure; Partitioned; SameSite=None; Max-Age=600", KEY_A, 1000)
    assert full["codes"] == ["quota-exceeded"]
    assert full["state"] == state
    replaced = store(state, "c3=new; Secure; Partitioned; SameSite=None; Max-Age=600", KEY_A, 1000)
    assert replaced["codes"] == []
    assert len(replaced["state"]["partitions"][KEY_A]) == 8
    assert replaced["state"]["partitions"][KEY_A][3]["value"] == "new"
    assert read(replaced["state"], KEY_A, "c3", 1000)["value"] == "new"
    assert summary(replaced["state"]) == {"partitions": 1, "cookies": 8, "by_partition": {KEY_A: 8}}
    assert evict(replaced["state"], 1600)["removed"] == ()
    gone = evict(replaced["state"], 1601)
    assert gone["removed"] == tuple(sorted(KEY_A + "|c" + str(index) for index in range(8)))
    assert gone["state"]["partitions"] == {}