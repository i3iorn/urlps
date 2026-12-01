"""Tests for the opt-in subdomain takeover heuristic check.

The DNS layer is faked: no test performs real network I/O.  dnspython is
not installed in the test environment, so a fake module is injected into
``url_checks`` for the positive cases; the missing-dependency behavior is
exercised separately.
"""

from __future__ import annotations

import types
import warnings

import pytest

from urlps._security import SecurityServices, collect_security_findings, url_checks
from urlps._security.policy import SecurityPolicy
from urlps._security.url_checks import check_subdomain_takeover, is_takeover_pattern


class _FakeResolver:
    """Stands in for dns.resolver: a map of name -> CNAME target (or None)."""

    NoAnswer = type("NoAnswer", (Exception,), {})
    NXDOMAIN = type("NXDOMAIN", (Exception,), {})

    def __init__(self, chain: dict[str, str | None], raise_after: int | None = None):
        self.chain = chain
        self.calls: list[str] = []
        self.raise_after = raise_after

    def resolve(self, name: str, record_type: str, lifetime: float):
        assert record_type == "CNAME"
        self.calls.append(name)
        if self.raise_after is not None and len(self.calls) > self.raise_after:
            raise url_checks.dns.exception.DNSException("resolver failure")
        target = self.chain.get(name)
        if target is None:
            raise self.NoAnswer()
        return [types.SimpleNamespace(target=target)]


def install_fake_resolver(monkeypatch: pytest.MonkeyPatch, resolver: _FakeResolver) -> None:
    """Point the module at a fake dnspython regardless of whether it is installed."""
    fake_dns = types.SimpleNamespace(
        resolver=types.SimpleNamespace(
            resolve=resolver.resolve,
            NoAnswer=resolver.NoAnswer,
            NXDOMAIN=resolver.NXDOMAIN,
        ),
        exception=types.SimpleNamespace(DNSException=type("DNSException", (Exception,), {})),
    )
    monkeypatch.setattr(url_checks, "dns", fake_dns, raising=False)
    monkeypatch.setattr(url_checks, "_HAS_DNSPYTHON", True)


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


def test_host_itself_is_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"user.github.io": None})  # no CNAME: already parked there
    install_fake_resolver(monkeypatch, resolver)
    assert check_subdomain_takeover("user.github.io") is True
    assert resolver.calls == ["user.github.io"]


def test_cname_chain_reaches_pattern(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"example.com": "alias.vercel.app", "alias.vercel.app": None})
    install_fake_resolver(monkeypatch, resolver)
    assert check_subdomain_takeover("example.com") is True


def test_benign_host_without_cname(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"example.com": None})
    install_fake_resolver(monkeypatch, resolver)
    assert check_subdomain_takeover("example.com") is False


def test_cname_loop_terminates(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"a.example": "b.example", "b.example": "a.example"})
    install_fake_resolver(monkeypatch, resolver)
    assert check_subdomain_takeover("a.example") is False
    assert len(resolver.calls) <= 3


def test_hop_cap_limits_queries(monkeypatch: pytest.MonkeyPatch) -> None:
    # A chain of 30 hops must be cut off at _MAX_CNAME_HOPS.
    chain: dict[str, str | None] = {f"h{i}.example": f"h{i + 1}.example" for i in range(30)}
    resolver = _FakeResolver(chain)
    install_fake_resolver(monkeypatch, resolver)
    assert check_subdomain_takeover("h0.example", deadline_seconds=60.0) is False
    assert len(resolver.calls) <= url_checks._MAX_CNAME_HOPS


def test_dns_error_fails_open_without_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"example.com": None}, raise_after=0)
    install_fake_resolver(monkeypatch, resolver)
    # dnspython's own DNSException base is raised: fail open, no crash.
    assert check_subdomain_takeover("example.com") is False


def test_zero_deadline_makes_no_queries(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"example.com": "alias.vercel.app"})
    install_fake_resolver(monkeypatch, resolver)
    assert check_subdomain_takeover("example.com", deadline_seconds=0.0) is False
    assert resolver.calls == []


def test_missing_dependency_warns_and_fails_open(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(url_checks, "_HAS_DNSPYTHON", False)
    monkeypatch.setattr(url_checks, "_dependency_warning_issued", False)
    with pytest.warns(RuntimeWarning, match=r"urlps\[dns\]"):
        assert check_subdomain_takeover("example.com") is False
    # The warning is issued once per process; the second call stays silent.
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert check_subdomain_takeover("example.com") is False


def test_flag_off_makes_no_dns_query(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"example.com": "alias.vercel.app"})
    install_fake_resolver(monkeypatch, resolver)
    findings = collect_security_findings(
        "http://example.com/",
        policy=SecurityPolicy.strict(check_subdomain_takeover=False),
        services=SecurityServices(),
    )
    assert resolver.calls == []
    assert all(f.code != "subdomain_takeover" for f in findings)


def test_ip_literal_host_costs_no_dns_query(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"169.254.169.254": "evil.vercel.app"})
    install_fake_resolver(monkeypatch, resolver)
    findings = collect_security_findings(
        "http://169.254.169.254/latest/meta-data/",
        policy=SecurityPolicy.strict(check_subdomain_takeover=True),
        services=SecurityServices(),
    )
    assert resolver.calls == []
    assert all(f.code != "subdomain_takeover" for f in findings)


def test_name_host_with_pattern_cname_yields_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _FakeResolver({"example.com": "alias.vercel.app", "alias.vercel.app": None})
    install_fake_resolver(monkeypatch, resolver)
    findings = collect_security_findings(
        "http://example.com/",
        policy=SecurityPolicy.strict(check_subdomain_takeover=True),
        services=SecurityServices(),
    )
    codes = [f.code for f in findings]
    assert codes.count("subdomain_takeover") == 1
