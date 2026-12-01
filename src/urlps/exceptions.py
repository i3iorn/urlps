"""
Security‑focused exception hierarchy for urlps.

All exceptions inherit from URLpError and provide:
- A human‑readable message
- Optional offending value (safely truncated)
- Optional URL component name
- Optional typed error code
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Final

_MAX_VALUE_LENGTH: Final[int] = 200


def _safe_truncated_repr(value: Any, max_length: int = _MAX_VALUE_LENGTH) -> str:
    """Return a truncated repr(value) with strict length limits."""
    try:
        raw = repr(value)
    except Exception:
        return "<unrepresentable>"
    if len(raw) > max_length:
        return raw[: max_length - 3] + "..."
    return raw


class ErrorCode(Enum):
    """Stable error codes for structured downstream handling."""

    SSRF_RISK = "ssrf_risk"
    DNS_RATE_LIMITED = "dns_rate_limited"
    DNS_RESOLUTION_FAILED = "dns_resolution_failed"
    DNS_CONNECTION_FAILED = "dns_connection_failed"
    PHISHING_DOMAIN = "phishing_domain"
    PHISHING_DB_UNAVAILABLE = "phishing_db_unavailable"
    DOUBLE_ENCODING = "double_encoding"
    PATH_TRAVERSAL = "path_traversal"
    OPEN_REDIRECT = "open_redirect"
    #: Deprecated: never emitted. See MIXED_SCRIPT_LABEL and CONFUSABLE_HOST.
    MIXED_SCRIPTS = "mixed_scripts"
    #: Deprecated: never emitted.
    SUSPICIOUS_PUNYCODE = "suspicious_punycode"
    PARSER_CONFUSION = "parser_confusion"
    #: Deprecated: never emitted. Retained so existing `except ... if e.code
    #: is ErrorCode.QUERY_INJECTION` handlers keep importing.
    QUERY_INJECTION = "query_injection"
    CREDENTIALS_IN_URL = "credentials_in_url"
    DANGEROUS_PORT = "dangerous_port"
    #: Deprecated: never emitted.
    NON_CANONICAL_URL = "non_canonical_url"
    INVALID_IPV6_ZONE_ID = "invalid_ipv6_zone_id"

    #: A label written entirely in a non-Latin script whose characters are all
    #: Latin lookalikes -- "раураӏ.com". Distinct from MIXED_SCRIPT_LABEL:
    #: nothing is mixed, the whole label is a disguise.
    CONFUSABLE_HOST = "confusable_host"
    #: A single label mixing scripts, e.g. "pаypal" (Latin p, Cyrillic а).
    MIXED_SCRIPT_LABEL = "mixed_script_label"
    #: A host containing a codepoint UTS-46 disallows outright.
    IDNA_DISALLOWED = "idna_disallowed"
    #: Bidirectional control characters in the host (U+202A-202E, U+2066-2069),
    #: used to make a hostname render right-to-left and read as another domain.
    BIDI_CONTROL_IN_HOST = "bidi_control_in_host"
    #: Zero-width or invisible characters in the host (U+200B-200D, U+FEFF).
    ZERO_WIDTH_IN_HOST = "zero_width_in_host"
    #: An "xn--" label that is not decodable Punycode.
    INVALID_PUNYCODE = "invalid_punycode"
    #: A host's CNAME chain points to a potentially unclaimed cloud resource.
    SUBDOMAIN_TAKEOVER = "subdomain_takeover"
    #: A script-like payload detected in the URL path (e.g. <script>...).
    SCRIPT_PAYLOAD_IN_PATH = "script_payload_in_path"
    #: An inline event handler detected in the URL path or query (e.g. onload=...).
    INLINE_EVENT_HANDLER = "inline_event_handler"
    #: A scheme the policy does not allow (``allowed_schemes``).
    UNSUPPORTED_SCHEME = "unsupported_scheme"
    #: A scheme that executes code or reaches local resources (javascript:,
    #: data:, file:, ...), not allowed unless ``allow_custom_scheme``.
    UNSAFE_SCHEME = "unsafe_scheme"


class URLpError(Exception):
    """Base class for all urlps exceptions.

    Attributes:
        message: Human‑readable description.
        value: Offending value (optional).
        component: URL component name (optional).
        code: Typed error code (optional).
    """

    # Deliberately NOT __slots__: ``DNSResolutionError`` is also an OSError
    # (so the create_guarded_connection() drop-in contract works -- resolution
    # failures surface as socket-error-family exceptions to urllib3/requests
    # retry logic), and OSError is dict-backed, which the exact layout of a
    # __slots__-based hierarchy cannot be combined with in multiple
    # inheritance ("multiple bases have instance lay-out conflict"). The
    # per-instance dict is a negligible cost on the exception path.

    def __init__(
        self,
        message: str,
        *,
        value: Any = None,
        component: str | None = None,
        code: ErrorCode | None = None,
    ) -> None:
        super().__init__(message)
        self.message: str = message
        self.value: Any = value
        self.component: str | None = component
        self.code: ErrorCode | None = code

    def __str__(self) -> str:
        base = self.message

        parts = []
        if self.code is not None:
            parts.append(f"code={self.code.value}")
        if self.component is not None:
            parts.append(f"component={self.component!r}")
        if self.value is not None:
            parts.append(f"value={_safe_truncated_repr(self.value)}")

        if parts:
            return f"{base} ({', '.join(parts)})"
        return base


# ---------------------------------------------------------------------------
# Specific Exception Types
# ---------------------------------------------------------------------------


class SecurityPolicyError(URLpError):
    """Raised when an invalid or unsupported security policy is requested."""


class InvalidURLError(URLpError):
    """Raised for invalid URLs or invalid URL components."""


class PhishingDatabaseError(URLpError):
    """Raised when phishing database retrieval fails."""


class URLParseError(InvalidURLError):
    """Raised when parsing a URL fails."""


class URLBuildError(InvalidURLError):
    """Raised when constructing a URL from components fails."""


class UnsupportedSchemeError(URLParseError):
    """Raised when a scheme is unrecognized or disallowed.

    A ``URLParseError`` too: urlps 1.1 raised ``URLParseError`` for an
    unsafe scheme such as ``javascript:``, so handlers written for that keep
    catching it.
    """


class RelativeReferenceError(InvalidURLError):
    """Raised when a relative reference is invalid."""


class QueryParsingError(InvalidURLError):
    """Raised when parsing a query string fails."""


class HostValidationError(InvalidURLError):
    """Raised when a host component is invalid."""


class PortValidationError(InvalidURLError):
    """Raised when a port is missing or invalid."""


class FragmentEncodingError(InvalidURLError):
    """Raised when a fragment is invalid or cannot be encoded."""


class UserInfoParsingError(InvalidURLError):
    """Raised when userinfo is invalid or cannot be parsed."""


class MissingHostError(InvalidURLError):
    """Raised when a required host is missing."""


# ---------------------------------------------------------------------------
# DNS‑related Exceptions
# ---------------------------------------------------------------------------


class DNSRateLimiterError(URLpError):
    """Raised when DNS rate limiting encounters an invalid state or input."""


class DNSRebindingError(InvalidURLError):
    """Base class for DNS rebinding validation failures."""


class DNSRateLimitError(DNSRebindingError):
    """Raised when DNS checks exceed rate limits.

    Retryable: ``retry_after`` is the number of seconds until the limiter
    would allow a lookup for this host again (``None`` if unknown).
    """

    def __init__(self, message: str, *, retry_after: float | None = None, **kwargs: Any) -> None:
        super().__init__(message, **kwargs)
        self.retry_after: float | None = retry_after


class DNSResolutionError(DNSRebindingError, OSError):
    """Raised when DNS resolution fails.

    Also an :class:`OSError`, because ``create_guarded_connection()`` is a
    drop-in for ``socket.create_connection`` and urllib3's ``create_connection``
    -- and the failure it reports (``getaddrinfo`` could not resolve a name)
    would in the un-guarded stack surface as ``socket.gaierror``, an OSError
    everyone's retry logic catches. A plain-Exception escape here bypasses
    `except OSError`/socket-error handling in consuming HTTP clients.
    Both hierarchies remain true, so ``except InvalidURLError`` keeps working.
    """


class DNSConnectionError(DNSRebindingError):
    """Raised when post‑resolution connection checks fail."""


__all__ = [
    "DNSConnectionError",
    "DNSRateLimitError",
    "DNSRebindingError",
    "DNSResolutionError",
    "ErrorCode",
    "FragmentEncodingError",
    "HostValidationError",
    "InvalidURLError",
    "MissingHostError",
    "PhishingDatabaseError",
    "PortValidationError",
    "QueryParsingError",
    "RelativeReferenceError",
    "SecurityPolicyError",
    "URLBuildError",
    "URLParseError",
    "URLpError",
    "UnsupportedSchemeError",
    "UserInfoParsingError",
]
