"""Tests for the opt-in subdomain takeover heuristic check.

dnspython is not installed in the test environment: positive cases inject a
fake resolver via the documented ``cname_resolver`` parameter; the
missing-dependency behavior and the dnspython-backed default resolver (with
its cache and rate-limiter charging) are exercised separately by patching
the module-level optional import and the limiter accessor. No test performs
real network I/O.
"""

from __future__ import annotations

import types

import pytest

from urlps._security import SecurityServices, collect_security_findings, url_checks
from urlps._security.policy import SecurityPolicy
from urlps._security.url_checks import check_subdomain_takeover, is_takeover_pattern


class _ChainResolver:
    """Stands in for a CNAME resolver: a map of name -> target (or None)."""

    def __init__(self, chain: dict[str, str | None]):
        self.chain = chain
        self.calls: list[str] = []

    def __call__(self, name: str, lifetime: float) -> str | None:
        assert lifetime <= 5.0
        self.calls.append(name)
        return self.chain.get(name)


class _CountingLimiter:
    """Minimal DNSRateLimiter stand-in: allow or deny, and record charges."""

    def __init__(self, allowed: bool = True):
        self.allowed = allowed
        self.queries: list[str] = []
        self.charges: list[str] = []

    def is_allowed(self, host: str) -> bool:
        self.queries.append(host)
        return self.allowed

    def record_lookup(self, host: str) -> None:
        self.charges.append(host)


@pytest.fixture(autouse=True)
def _clean_cname_cache():
    """Isolate the module-level CNAME cache between tests."""
    url_checks._cname_lookup.cache_clear()
    yield
    url_checks._cname_lookup.cache_clear()


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("bucket.s3.amazonaws.com", True),
        ("bucket.s3-website-us-east-1.amazonaws.com", True),
        ("bucket.s3-website.eu-west-1.amazonaws.com", True),
        ("d1234.cloudfront.net", True),
        ("my-app.herokuapp.com", True),
        ("user.github.io", True),
        ("project.pages.dev", True),
        ("nots3.amazonaws.com", False),
        ("evil-cloudfront.example.com", False),
        ("example.com", False),
        ("github.io.evil.example", False),
    ],
)
def test_is_takeover_pattern(target: str, expected: bool) -> None:
    assert is_takeover_pattern(target) is expected


def test_pattern_host_short_circuits_before_dns() -> None:
    resolver = _ChainResolver({"user.github.io": None})
    assert check_subdomain_takeover("user.github.io", cname_resolver=resolver) is True
    assert resolver.calls == []


def test_cname_chain_reaches_pattern() -> None:
    resolver = _ChainResolver({"example.com": "alias.vercel.app", "alias.vercel.app": None})
    assert check_subdomain_takeover("example.com", cname_resolver=resolver) is True


def test_benign_host_without_cname() -> None:
    resolver = _ChainResolver({"example.com": None})
    assert check_subdomain_takeover("example.com", cname_resolver=resolver) is False


def test_cname_loop_terminates() -> None:
    resolver = _ChainResolver({"a.example": "b.example", "b.example": "a.example"})
    assert check_subdomain_takeover("a.example", cname_resolver=resolver) is False
    assert len(resolver.calls) <= 3


def test_hop_cap_limits_queries() -> None:
    # A chain of 30 hops must be cut off at _MAX_CNAME_HOPS.
    chain: dict[str, str | None] = {f"h{i}.example": f"h{i + 1}.example" for i in range(30)}
    resolver = _ChainResolver(chain)
    assert check_subdomain_takeover("h0.example", deadline_seconds=60.0, cname_resolver=resolver) is False
    assert len(resolver.calls) <= url_checks._MAX_CNAME_HOPS


def test_zero_deadline_makes_no_queries() -> None:
    resolver = _ChainResolver({"example.com": "alias.vercel.app"})
    assert check_subdomain_takeover("example.com", deadline_seconds=0.0, cname_resolver=resolver) is False
    assert resolver.calls == []


def test_missing_dependency_warns_and_fails_open(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(url_checks, "_HAS_DNSPYTHON", False)
    monkeypatch.setattr(url_checks, "_dependency_warning_issued", False)
    with pytest.warns(RuntimeWarning, match=r"urlps\[dns\]"):
        assert check_subdomain_takeover("example.com") is False
    # The warning is issued once per process; the second call stays silent.
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert check_subdomain_takeover("example.com") is False


def test_rate_limited_host_fails_open_without_queries() -> None:
    resolver = _ChainResolver({"example.com": "alias.vercel.app"})
    limiter = _CountingLimiter(allowed=False)
    assert check_subdomain_takeover("example.com", limiter=limiter, cname_resolver=resolver) is False
    assert limiter.queries == ["example.com"]
    assert resolver.calls == []


def _install_fake_dnspython(monkeypatch: pytest.MonkeyPatch, resolver_obj) -> None:
    """Point the module at a fake dnspython regardless of whether it is installed."""
    fake_dns = types.SimpleNamespace(
        resolver=types.SimpleNamespace(
            resolve=resolver_obj.resolve,
            NoAnswer=type("NoAnswer", (Exception,), {}),
            NXDOMAIN=type("NXDOMAIN", (Exception,), {}),
        ),
        exception=types.SimpleNamespace(DNSException=type("DNSException", (Exception,), {})),
    )
    monkeypatch.setattr(url_checks, "dns", fake_dns, raising=False)
    monkeypatch.setattr(url_checks, "_HAS_DNSPYTHON", True)


def test_real_lookups_charge_the_shared_limiter(monkeypatch: pytest.MonkeyPatch) -> None:
    # The default (dnspython-backed) path: a fake module stands in for the
    # optional import, and a counting limiter for the process-global one.

    class _FakeResolver:
        def resolve(self, name: str, record_type: str, lifetime: float):
            assert record_type == "CNAME"
            if name == "alias.vercel.app":
                raise url_checks.dns.resolver.NoAnswer()
            return [types.SimpleNamespace(target="alias.vercel.app.")]

    _install_fake_dnspython(monkeypatch, _FakeResolver())
    limiter = _CountingLimiter()
    monkeypatch.setattr(url_checks, "get_dns_rate_limiter", lambda: limiter)

    # First call: a real miss -> the limiter is charged.
    assert check_subdomain_takeover("example.com", deadline_seconds=60.0) is True
    assert limiter.charges == ["example.com"]
    limiter.charges.clear()
    # Second call: served from the cname_targets cache -> no new charge.
    assert check_subdomain_takeover("example.com", deadline_seconds=60.0) is True
    assert limiter.charges == []


def test_flag_off_makes_no_dns_query() -> None:
    findings = collect_security_findings(
        "http://example.com/",
        policy=SecurityPolicy.strict(check_subdomain_takeover=False),
        services=SecurityServices(),
    )
    assert all(f.code != "subdomain_takeover" for f in findings)


def test_ip_literal_host_costs_no_dns_query() -> None:
    findings = collect_security_findings(
        "http://169.254.169.254/latest/meta-data/",
        policy=SecurityPolicy.strict(check_subdomain_takeover=True),
        services=SecurityServices(),
    )
    assert all(f.code != "subdomain_takeover" for f in findings)


def test_name_host_with_pattern_cname_yields_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeResolver:
        def resolve(self, name: str, record_type: str, lifetime: float):
            assert record_type == "CNAME"
            if name == "alias.vercel.app":
                raise url_checks.dns.resolver.NoAnswer()
            return [types.SimpleNamespace(target="alias.vercel.app.")]

    _install_fake_dnspython(monkeypatch, _FakeResolver())
    monkeypatch.setattr(url_checks, "get_dns_rate_limiter", lambda: _CountingLimiter())
    findings = collect_security_findings(
        "http://example.com/",
        policy=SecurityPolicy.strict(check_subdomain_takeover=True),
        services=SecurityServices(),
    )
    codes = [f.code for f in findings]
    assert codes.count("subdomain_takeover") == 1
