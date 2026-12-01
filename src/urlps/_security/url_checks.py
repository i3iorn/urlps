"""URL string-level security heuristics.

Redaction moved to :mod:`urlps._redaction`; its names are re-exported here
for compatibility.
"""

from __future__ import annotations

import ipaddress
import re
import time
import unicodedata
import warnings
from collections.abc import Callable
from typing import Any, cast
from urllib.parse import unquote, urlparse, urlsplit, urlunparse

# Optional DNS dependency for subdomain takeover detection.  dnspython ships
# no stubs and is not a required dependency, so the import is guarded and
# marked for the type checker.
try:
    import dns.exception
    import dns.resolver

    _HAS_DNSPYTHON = True
except ImportError:
    dns = cast(Any, None)
    _HAS_DNSPYTHON = False

from .._cache_config import SECURITY_CACHE_SIZE, bounded_lru_cache
from .._patterns import PATTERNS
from .._redaction import (  # noqa: F401 -- re-exported for compatibility
    _SENSITIVE_KEY_PARTS,
    _SENSITIVE_QUERY_KEYS,
    _USERINFO_LIKE,
    REDACTED,
    UNPARSEABLE_URL_PLACEHOLDER,
    _is_sensitive_key,
    _redact_pairs,
    _redact_userinfo,
    redact_component,
    redact_url_for_logs,
)
from .._resolve import normalize_dot_segments
from ..constants import DANGEROUS_PORTS, DEFAULT_DNS_DEADLINE_SECONDS, DEFAULT_PORTS
from .dns_guard import DNSRateLimiter, get_dns_rate_limiter

_TRACKED_UNICODE_SCRIPTS = frozenset(
    {
        "LATIN",
        "CYRILLIC",
        "GREEK",
        "ARMENIAN",
        "HEBREW",
        "ARABIC",
        "THAI",
        "HANGUL",
        "HIRAGANA",
        "KATAKANA",
        "CJK",
    }
)


@bounded_lru_cache(maxsize=SECURITY_CACHE_SIZE, group="security")
def find_authority_marker(url: str) -> int:
    """Return the index of a genuine scheme '://' authority marker, or -1.

    A '://' only counts as a real scheme separator when nothing before it
    contains a '/', '?', or '#'. Otherwise it is embedded content (e.g. a
    redirect target in a query value like '?next=http://host') on what is
    actually a scheme-less, relative reference -- not a real authority.

    Performance: cached since callers (has_parser_confusion,
    extract_host_and_path, has_scheme_authority) are all invoked on the same
    URL string within a single parse/validate cycle.
    """
    if not isinstance(url, str):
        return -1
    idx = url.find("://")
    if idx == -1:
        return -1
    prefix = url[:idx]
    if "/" in prefix or "?" in prefix or "#" in prefix:
        return -1
    return idx


def has_scheme_authority(url: str) -> bool:
    """Return True if url has a genuine scheme authority ('scheme://...') or is protocol-relative ('//...')."""
    if not isinstance(url, str):
        return False
    return find_authority_marker(url) != -1 or url.startswith("//")


def has_mixed_scripts(host: str) -> bool:
    """Deprecated: a coarse mixed-script heuristic, superseded by ``host_analysis.analyze_host``.

    .. deprecated::
        parse_url() does not use it: its homograph detection is the UTS-39
        per-label analysis behind ``enforce_mixed_scripts``. Will be removed
        in a future major release.
    """
    warnings.warn(
        "has_mixed_scripts() is deprecated; use urlps._security.host_analysis.analyze_host(). "
        "It will be removed in a future major release.",
        DeprecationWarning,
        stacklevel=2,
    )
    return _has_mixed_scripts(host)


@bounded_lru_cache(maxsize=SECURITY_CACHE_SIZE, group="security", name="has_mixed_scripts")
def _has_mixed_scripts(host: str) -> bool:
    """Detect potential homograph attacks using mixed Unicode scripts (legacy heuristic)."""
    if not isinstance(host, str):
        return False

    try:
        host.encode("ascii")
        return False
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass

    scripts: set[str] = set()
    try:
        for char in host:
            if char.isalpha():
                script = unicodedata.name(char, "").split(" ", 1)[0]
                if script in _TRACKED_UNICODE_SCRIPTS:
                    scripts.add(script)
        return len(scripts) > 1
    except (ValueError, KeyError):
        return False


def has_double_encoding(value: str) -> bool:
    """Detect potential double-encoding attacks."""
    if not isinstance(value, str):
        return False
    return bool(PATTERNS["double_encode"].search(value))


def has_path_traversal(path: str) -> bool:
    """Detect path traversal attempts (.., null bytes, encoded variants)."""
    if not isinstance(path, str):
        return False
    if ".." in path or "\x00" in path:
        return True
    try:
        decoded = unquote(path)
        if ".." in decoded or "\x00" in decoded:
            return True
        if ".." in unquote(decoded):
            return True
    except (ValueError, UnicodeDecodeError):
        return False
    return False


def is_open_redirect_risk(path: str) -> bool:
    """Check if path could cause an open redirect (//, backslash), including percent-encoded forms.

    A raw backslash or leading "//" is checked first since some clients
    (older IIS/browser combinations) treat a backslash as a path separator
    equivalent to "/". The same check is repeated against the percent-decoded
    form so an encoded backslash (e.g. "%5c") can't slip past by only ever
    appearing "safe" in its raw, still-encoded representation.
    """
    if not isinstance(path, str):
        return False
    if "\\" in path or path.startswith("//"):
        return True
    try:
        decoded = unquote(path)
    except (ValueError, UnicodeDecodeError):
        return False
    return "\\" in decoded or decoded.startswith("//")


def _has_mixed_path_separators(after_scheme: str) -> bool:
    return "/" in after_scheme and "\\" in after_scheme


def _has_slash_before_domain_dot(after_scheme: str) -> bool:
    slash_pos = after_scheme.find("/")
    dot_pos = after_scheme.find(".")
    return slash_pos != -1 and dot_pos != -1 and slash_pos < dot_pos


def _extract_authority_and_rest(after_scheme: str) -> tuple[str, str]:
    end = len(after_scheme)
    for terminator in ("/", "?", "#"):
        idx = after_scheme.find(terminator)
        if idx != -1:
            end = min(end, idx)
    return after_scheme[:end], after_scheme[end:]


def _has_component_ordering_confusion(rest: str) -> bool:
    if "#" in rest:
        slash_pos = rest.find("/")
        hash_pos = rest.find("#")
        if slash_pos != -1 and hash_pos < slash_pos:
            return True

    if "?" in rest:
        slash_pos = rest.find("/")
        query_pos = rest.find("?")
        if slash_pos != -1 and query_pos < slash_pos:
            return True

    return False


def _has_multiple_at_symbols(authority: str) -> bool:
    return authority.count("@") > 1


def _has_confusing_userinfo_markers(authority: str) -> bool:
    at_count = authority.count("@")
    if at_count == 0:
        return False
    before_last_at, _ = authority.rsplit("@", 1)
    return any(terminator in before_last_at for terminator in ("/", "?", "#"))


@bounded_lru_cache(maxsize=SECURITY_CACHE_SIZE, group="security")
def has_parser_confusion(url: str) -> bool:
    """Detect ambiguous URLs that could be parsed differently by different parsers.

    Performance: cached because URL.__init__ calls this once as a pre-check
    and once again as part of full security-finding collection for the same
    string.
    """
    marker = find_authority_marker(url)
    if marker == -1:
        return False

    after_scheme = url[marker + 3 :]

    # Cheap guards ahead of the helper cascade below: "\\" and "@" are each
    # checked by two of the helpers, so a single membership test up front
    # lets the overwhelmingly common case (neither character present) skip
    # straight past both pairs instead of calling into each one to find out.
    has_backslash = "\\" in after_scheme

    if has_backslash and _has_mixed_path_separators(after_scheme):
        return True
    if _has_slash_before_domain_dot(after_scheme):
        return True

    authority, rest = _extract_authority_and_rest(after_scheme)
    if _has_component_ordering_confusion(rest):
        return True

    if not authority:
        return False
    if has_backslash and "\\" in authority:
        return True
    if "@" in authority:
        if _has_multiple_at_symbols(authority):
            return True
        if _has_confusing_userinfo_markers(authority):
            return True

    return False


def has_credentials(url: str) -> bool:
    """Detect URLs containing credentials (userinfo) in authority."""
    if not isinstance(url, str):
        return False
    if not url:
        return False

    try:
        parsed = urlsplit(url)
    except ValueError:
        return False

    # urlsplit() populates netloc for both absolute and scheme-relative URLs.
    return "@" in parsed.netloc


def extract_host_and_path(url: str) -> tuple[str, str]:
    """Extract host and path portions from URL for security checks."""
    marker = find_authority_marker(url)
    if marker != -1:
        after_scheme = url[marker + 3 :]
    elif url.startswith("//"):
        after_scheme = url[2:]
    else:
        return "", ""

    # The authority ends at the first "/", "?" or "#" (RFC 3986 §3.2), not
    # just at "/". Splitting on "/" alone read "http://127.0.0.1?x" as host
    # "127.0.0.1?x" -- not an IP, so the SSRF check passed -- while the
    # parser (which splits off "#" and "?" first) produced host "127.0.0.1".
    host_portion, rest = _extract_authority_and_rest(after_scheme)
    path_portion = rest if rest.startswith("/") else ""

    # Userinfo and explicit ports are the exception rather than the rule, so
    # keep the cheap "x in s" pre-check here: it lets the common case (no
    # "@"/":") skip straight past without paying for a partition() call and
    # tuple allocation that would just be discarded.
    if "@" in host_portion:
        host_portion = host_portion.split("@", 1)[1]

    if ":" in host_portion and not host_portion.startswith("["):
        host_portion = host_portion.split(":", 1)[0]
    elif host_portion.startswith("[") and "]:" in host_portion:
        host_portion = host_portion.split("]:", 1)[0] + "]"

    if path_portion:
        path_portion = path_portion.split("?", 1)[0].split("#", 1)[0]

    return host_portion, path_portion


def is_commonly_abused_port(port: int | None) -> bool:
    """Whether ``port`` is one commonly abused for SSRF / protocol smuggling (SSH, SMTP, databases...)."""
    return port is not None and port in DANGEROUS_PORTS


def is_dangerous_port(port: int | None, block_dangerous_ports: bool = False) -> bool:
    """Compatibility wrapper: :func:`is_commonly_abused_port`, gated by a flag.

    The flag duplicated the policy's own ``block_dangerous_ports``; the
    security checks now ask the policy and call the plain predicate.
    """
    return block_dangerous_ports and is_commonly_abused_port(port)


def normalize_url_unicode(url: str) -> str:
    """Normalize URL to NFC form to prevent normalization-based bypasses."""
    if not isinstance(url, str):
        return url
    try:
        return unicodedata.normalize("NFC", url)
    except (ValueError, TypeError):
        return url


def has_suspicious_punycode(host: str) -> bool:
    """Detect suspicious Punycode/IDN domains with confusable characters.

    .. deprecated::
        This predates and is superseded by the real UTS-39 script/confusable
        analysis in ``host_analysis.analyze_host`` (what ``parse_url()``
        actually enforces via ``enforce_mixed_scripts``/
        ``enforce_confusable_host``). Its own heuristics here (hardcoded
        suspicious-TLD and brand-name lists, ad hoc substring checks) are
        weaker and unmaintained. Will be removed in a future major release.
    """
    warnings.warn(
        "has_suspicious_punycode() is deprecated and uses weaker, unmaintained "
        "heuristics than parse_url()'s actual homograph detection; use "
        "urlps._security.host_analysis.analyze_host() instead. This function "
        "will be removed in a future major release.",
        DeprecationWarning,
        stacklevel=2,
    )
    if not isinstance(host, str) or not host:
        return False

    host_lower = host.lower()
    is_punycode = "xn--" in host_lower

    decoded_host = host_lower
    if is_punycode:
        try:
            labels = host_lower.split(".")
            decoded_labels = []
            for label in labels:
                if label.startswith("xn--"):
                    try:
                        decoded_labels.append(label.encode("ascii").decode("idna"))
                    except (UnicodeError, UnicodeDecodeError):
                        decoded_labels.append(label)
                else:
                    decoded_labels.append(label)
            decoded_host = ".".join(decoded_labels)
        except (UnicodeError, UnicodeDecodeError, ValueError):
            return True

    if _has_mixed_scripts(decoded_host):
        return True

    parts = decoded_host.split(".")
    if len(parts) < 2:
        return False

    tld = parts[-1]
    domain = parts[-2] if len(parts) >= 2 else ""

    suspicious_tlds = {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "pw",
        "top",
        "work",
        "click",
        "link",
        "xyz",
        "loan",
        "win",
        "bid",
        "racing",
        "download",
        "stream",
        "science",
        "accountant",
    }
    if is_punycode and tld in suspicious_tlds:
        return True

    confusable_pairs = ["rn", "vv", "cl", "l1", "0o"]
    if any(pair in domain for pair in confusable_pairs):
        return True

    if domain.count("-") > 2:
        return True

    has_digits = any(c.isdigit() for c in domain)
    has_non_ascii = False
    try:
        domain.encode("ascii")
    except (UnicodeEncodeError, UnicodeDecodeError):
        has_non_ascii = True

    if has_digits and has_non_ascii:
        return True

    if has_non_ascii:
        domain_no_punct = domain.replace("-", "").replace("_", "")
        if domain_no_punct and all(c.isdigit() for c in domain_no_punct if c.isalnum()):
            return True

    common_brands = [
        "paypal",
        "google",
        "amazon",
        "apple",
        "microsoft",
        "facebook",
        "twitter",
        "instagram",
        "netflix",
        "ebay",
        "bank",
        "secure",
        "login",
        "account",
        "verify",
    ]
    if has_non_ascii and any(brand in decoded_host for brand in common_brands):
        return True

    return False


def get_canonical_url(url: str) -> str | None:
    """Deprecated: a stdlib-based canonical form; use ``parse_url(url).canonicalize()``.

    .. deprecated::
        A fourth canonicalizer, used by nothing in urlps. Will be removed in a
        future major release.
    """
    warnings.warn(
        "get_canonical_url() is deprecated; use str(parse_url(url).canonicalize()). "
        "It will be removed in a future major release.",
        DeprecationWarning,
        stacklevel=2,
    )
    if not isinstance(url, str) or not url or find_authority_marker(url) == -1:
        return None

    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower() if parsed.scheme else ""

        netloc = parsed.netloc
        if netloc:
            userinfo = ""
            port = parsed.port

            if "@" in netloc:
                userinfo_part, netloc_without_userinfo = netloc.rsplit("@", 1)
                userinfo = userinfo_part + "@"
            else:
                netloc_without_userinfo = netloc

            if netloc_without_userinfo.startswith("["):
                if "]:" in netloc_without_userinfo:
                    host = netloc_without_userinfo.split("]:")[0] + "]"
                elif netloc_without_userinfo.endswith("]"):
                    host = netloc_without_userinfo
                else:
                    host = f"[{parsed.hostname}]" if parsed.hostname else ""
            else:
                host = parsed.hostname or ""
                if ":" in netloc_without_userinfo and not netloc_without_userinfo.startswith("["):
                    host = netloc_without_userinfo.split(":", 1)[0]

            host = host.lower()
            if host.endswith(".") and host != ".":
                host = host[:-1]

            if host.startswith("[") and host.endswith("]"):
                try:
                    ipv6_str = host[1:-1]
                    zone_id = ""
                    if "%" in ipv6_str:
                        ipv6_str, zone_id = ipv6_str.split("%", 1)
                        zone_id = "%" + zone_id
                    host = f"[{ipaddress.IPv6Address(ipv6_str)}{zone_id}]"
                except ValueError:
                    pass

            if port and DEFAULT_PORTS.get(scheme) == port:
                port = None

            netloc = f"{userinfo}{host}:{port}" if port else f"{userinfo}{host}"

        path = parsed.path
        if path:
            path = normalize_dot_segments(path)

            def replace_percent(match: re.Match[str]) -> str:
                hex_val = match.group(1)
                char = chr(int(hex_val, 16))
                if char.isalnum() or char in "-._~":
                    return char
                return f"%{hex_val.upper()}"

            path = re.sub(r"%([0-9A-Fa-f]{2})", replace_percent, path)

        query = parsed.query
        if query:
            query = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: f"%{m.group(1).upper()}", query)

        fragment = parsed.fragment
        if fragment:
            fragment = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: f"%{m.group(1).upper()}", fragment)

        return urlunparse((scheme, netloc, path, parsed.params, query, fragment))
    except (ValueError, AttributeError):
        return None


# Subdomain takeover detection patterns
# These are known cloud provider patterns where unclaimed resources can be taken over.
# Each entry is either a suffix (matched with str.endswith) or a regex matched
# against the end of the target name.
_TAKEOVER_PATTERNS: tuple[str, ...] = (
    # AWS S3 / CloudFront / Elastic Beanstalk
    ".s3.amazonaws.com",
    ".cloudfront.net",
    ".elasticbeanstalk.com",
    # Heroku
    ".herokuapp.com",
    ".heroku.com",
    # GitHub Pages
    ".github.io",
    # GitLab Pages
    ".gitlab.io",
    # Azure
    ".azurewebsites.net",
    ".cloudapp.net",
    ".trafficmanager.net",
    # Google Cloud
    ".appspot.com",
    ".run.app",
    # Firebase
    ".firebaseapp.com",
    ".web.app",
    # Shopify
    ".myshopify.com",
    # Fastly
    ".global.prod.fastly.net",
    # Netlify
    ".netlify.app",
    # Vercel
    ".vercel.app",
    # Surge
    ".surge.sh",
    # Pantheon
    ".pantheonsite.io",
    # Platform.sh
    ".platform.sh",
    # Fly.io
    ".fly.dev",
    # Render
    ".onrender.com",
    # DigitalOcean App Platform
    ".ondigitalocean.app",
    # Railway
    ".railway.app",
    # Cloudflare Pages
    ".pages.dev",
)

# S3 website endpoints are not a fixed suffix: the region slot varies
# (``bucket.s3-website-us-east-1.amazonaws.com`` and
# ``bucket.s3-website.us-east-1.amazonaws.com`` are both real), so a plain
# ``endswith`` can never match.  This pattern can.
_S3_WEBSITE_RE = re.compile(r"\.s3-website(?:-[a-z0-9-]+)?(?:\.[a-z0-9-]+)?\.amazonaws\.com$")

#: The whole CNAME walk must finish inside this budget; each hop gets a share.
_MAX_CNAME_HOPS = 10

#: Wall-clock ceiling on one CNAME hop's resolver wait.
_CNAME_HOP_TIMEOUT_SECONDS = 5.0

#: dnspython exceptions that end the chain walk (a missing CNAME is the
#: normal stop, so these fail the walk open rather than raising).
_CNAME_ERRORS: tuple[type[Exception], ...] = (
    (dns.resolver.NoAnswer, dns.exception.DNSException) if _HAS_DNSPYTHON else ()
)

_dependency_warning_issued = False


def _warn_missing_dependency() -> None:
    """Warn once per process that the takeover check cannot run."""
    global _dependency_warning_issued
    if _dependency_warning_issued:
        return
    _dependency_warning_issued = True
    warnings.warn(
        "check_subdomain_takeover requires dnspython (pip install urlps[dns]); returning False without checking.",
        RuntimeWarning,
        stacklevel=3,
    )


def _default_cname_resolver(name: str, lifetime: float) -> str | None:
    """Resolve one CNAME hop with dnspython; None when the name has no CNAME."""
    if not _HAS_DNSPYTHON:
        return None
    answers = dns.resolver.resolve(name, "CNAME", lifetime=lifetime)
    if not answers:
        return None
    return str(answers[0].target).rstrip(".").lower() or None


@bounded_lru_cache(maxsize=SECURITY_CACHE_SIZE, group="security")
def _cname_lookup(name: str) -> str | None:
    """Cached first-CNAME-target lookup, bounded like the other security caches."""
    return _default_cname_resolver(name, _CNAME_HOP_TIMEOUT_SECONDS)


def check_subdomain_takeover(
    host: str,
    deadline_seconds: float = DEFAULT_DNS_DEADLINE_SECONDS,
    *,
    limiter: DNSRateLimiter | None = None,
    cname_resolver: Callable[[str, float], str | None] | None = None,
) -> bool:
    """Check if a host's CNAME chain points to a potentially unclaimed cloud resource.

    This is a heuristic check that:
    1. Resolves the host's CNAME chain (requires dnspython)
    2. Checks the host itself and every CNAME target against known cloud
       provider takeover patterns

    Returns True if a potential takeover risk is detected.

    Note: This is a best-effort heuristic. A positive result indicates
    *potential* risk; manual verification is required.  Without dnspython
    the check cannot run and returns False (a
    :class:`RuntimeWarning` is emitted once).  The whole walk is bounded
    by ``deadline_seconds`` (wall clock).

    The walk shares the module's DNS plumbing: lookups go through the
    process-global :class:`~urlps.DNSRateLimiter` (or ``limiter``), each
    real query is charged against it, a rate-limited host fails open
    (returns False) rather than spending more budget, and first-CNAME
    answers are cached in the registered bounded ``cname_targets`` cache
    (visible in ``urlps.get_cache_info("security")``).  A host that already
    matches a takeover pattern is reported without any DNS query.
    ``cname_resolver`` injects a test/integration resolver
    (``(name, lifetime_seconds) -> target | None``); injected resolvers
    bypass the shared cache.
    """
    if cname_resolver is None and not _HAS_DNSPYTHON:
        # An injected resolver needs no dnspython; the default path does.
        _warn_missing_dependency()
        return False

    # Short-circuit before any DNS work: a host already parked on a provider
    # pattern needs no CNAME hop to be a takeover candidate.
    if is_takeover_pattern(host):
        return True

    effective_limiter = limiter if limiter is not None else get_dns_rate_limiter()
    if cname_resolver is not None:
        resolve = cname_resolver
    else:
        resolve = _cached_cname_lookup
    deadline = time.monotonic() + max(0.0, float(deadline_seconds))
    current = host.lower().rstrip(".")
    seen: list[str] = []

    for _ in range(_MAX_CNAME_HOPS):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        # Rate-limited hosts fail open: skip the query (and do not charge
        # the limiter further), exactly like a timed-out hop.
        if effective_limiter is not None and not effective_limiter.is_allowed(current):
            break
        try:
            target = resolve(current, min(_CNAME_HOP_TIMEOUT_SECONDS, max(remaining, 0.0)))
        except _CNAME_ERRORS:
            break
        if target is None:
            break
        target = target.rstrip(".").lower()
        if target in seen:  # Loop detection
            break
        seen.append(target)
        if is_takeover_pattern(target):
            return True
        current = target

    return False


def _cached_cname_lookup(name: str, lifetime: float) -> str | None:
    """Cached CNAME lookup that charges the rate limiter only on real misses."""
    info_before = _cname_lookup.cache_info().misses
    target = _cname_lookup(name)
    if _cname_lookup.cache_info().misses > info_before:
        # A real query ran: charge the shared limiter for it.
        get_dns_rate_limiter().record_lookup(name)
    return target


def is_takeover_pattern(target: str) -> bool:
    """Check if a host or CNAME target matches known takeover patterns."""
    target = target.lower().rstrip(".")
    return any(target.endswith(pattern) for pattern in _TAKEOVER_PATTERNS) or bool(_S3_WEBSITE_RE.search(target))


__all__ = [
    "check_subdomain_takeover",
    "extract_host_and_path",
    "get_canonical_url",
    "has_credentials",
    "has_double_encoding",
    "has_mixed_scripts",
    "has_parser_confusion",
    "has_path_traversal",
    "has_scheme_authority",
    "has_suspicious_punycode",
    "is_commonly_abused_port",
    "is_dangerous_port",
    "is_open_redirect_risk",
    "is_takeover_pattern",
    "normalize_url_unicode",
]
