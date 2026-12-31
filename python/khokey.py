"""KHO KEY Python 3.10+ Online & Opt-in Offline License SDK.

Implements the KHO KEY runtime API:
- POST /api/v1/licenses/activate
- POST /api/v1/licenses/validate
- POST /api/v1/licenses/refresh
- GET  /api/v1/licenses/features
- POST /api/v1/licenses/deactivate
- GET  /api/v1/security/public-keys (same origin, when caching an offline token)

Security properties:
- Online-only and fail-closed by default: errors, invalid payloads, mismatched
  productCode or activationId, and HTTP redirects always deny access.
- Memory-only by default; optional opt-in Windows DPAPI CurrentUser persistence
  (via Windows crypt32.dll through stdlib ctypes, no plaintext fallback, never
  stores licenseKey).
- Opt-in Ed25519 (EdDSA) offline verification via lazy-imported `cryptography`:
  only falls back on connectivity loss or timeout during `restore_session(...,
  allow_offline=True)` validate — NEVER on TLS errors, HTTP errors, redirects,
  JSON/protocol errors, or during refresh.
- Single-process session file ownership: callers enabling a session file must
  ensure only one process manages that file at a time.
- Serialized single-use refresh rotation: old refresh tokens are retired in
  memory and any persisted session file is deleted BEFORE POST /refresh so old
  tokens can never be replayed even after timeout or crash.
"""

from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import re
import ssl
import sys
import threading
from typing import Any, Callable, Mapping, Protocol, runtime_checkable
import urllib.error
import urllib.parse
import urllib.request
import uuid

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_RESPONSE_BYTES",
    "MAX_SESSION_FILE_BYTES",
    "KhoKeyError",
    "KhoKeyConfigError",
    "KhoKeyNetworkError",
    "KhoKeyTlsError",
    "KhoKeyRedirectError",
    "KhoKeyProtocolError",
    "KhoKeyApiError",
    "KhoKeySessionStoreError",
    "KhoKeyOfflineError",
    "BindingConfig",
    "SessionBindingContext",
    "PersistedSessionRecord",
    "SessionStore",
    "WindowsDpapiSessionStore",
    "dpapi_protect",
    "dpapi_unprotect",
    "LicenseSession",
    "QuotaInfo",
    "Entitlement",
    "FeaturesResult",
    "ActivateResult",
    "ValidateResult",
    "RefreshResult",
    "DeactivateResult",
    "RawHttpResponse",
    "normalize_base_url",
    "normalize_domain",
    "normalize_feature_code",
    "utc_now_iso",
    "KhoKeyClient",
]

DEFAULT_BASE_URL = "https://api.khokey.xyz/api/v1/licenses"
DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB safety limit
MAX_SESSION_FILE_BYTES = 256 * 1024  # 256 KiB safety limit

_DPAPI_ENTROPY = b"khokey-python-dpapi-session-v1"
_DPAPI_SCHEMA_VERSION = 1
_CRYPTPROTECT_UI_FORBIDDEN = 0x01  # CurrentUser scope (LOCAL_MACHINE bit 0x04 NOT set)
_OFFLINE_EXPECTED_ISS = "khokey-platform"
_OFFLINE_ALLOWED_STATUSES = frozenset({"ACTIVE", "GRACE_PERIOD"})
_ALLOWED_PUBLIC_KEY_STATUSES = frozenset({"ACTIVE", "VERIFY_ONLY"})

_PRODUCT_CODE_RE = re.compile(r"^[a-zA-Z0-9_-]{2,32}$")
_FEATURE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
_CLEAN_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$|^localhost$",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"\s+")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_VALID_VALUE_TYPES = frozenset({"BOOLEAN", "INTEGER", "NUMERIC", "STRING", "JSON"})
_CLEAR_SESSION_403_REASONS = frozenset(
    {
        "LICENSE_REVOKED",
        "LICENSE_ARCHIVED",
        "ACTIVATION_INACTIVE",
        "PRODUCT_MISMATCH",
        "PRODUCT_DISCONTINUED",
        "BINDING_MISMATCH",
    }
)
_KEEP_SESSION_403_REASONS = frozenset(
    {
        "LICENSE_SUBSCRIPTION_PAUSED",
        "LICENSE_SUSPENDED",
        "LICENSE_EXPIRED",
        "LICENSE_PENDING",
        "LICENSE_GRACE_PERIOD",
        "LICENSE_INACTIVE",
    }
)


class KhoKeyError(Exception):
    """Base exception for all KHO KEY SDK errors."""


class KhoKeyConfigError(KhoKeyError):
    """Raised when SDK configuration or binding inputs are invalid."""


class KhoKeyNetworkError(KhoKeyError):
    """Raised when an HTTP/network/socket error or timeout occurs."""


class KhoKeyTlsError(KhoKeyNetworkError):
    """Raised when TLS/SSL certificate or handshake verification fails (never triggers offline fallback)."""


class KhoKeyRedirectError(KhoKeyNetworkError):
    """Raised when the server responds with an HTTP redirect (3xx)."""


class KhoKeyProtocolError(KhoKeyError):
    """Raised when a response violates the expected KHO KEY API contract."""


class KhoKeySessionStoreError(KhoKeyError):
    """Raised when encrypted session persistence fails or binding verification fails."""


class KhoKeyOfflineError(KhoKeyError):
    """Raised when opt-in offline Ed25519 verification fails or offline restrictions are violated."""


class KhoKeyApiError(KhoKeyError):
    """Raised when the KHO KEY server returns a non-2xx API error response."""

    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        message: str,
        reason_code: str | None = None,
        details: dict[str, Any] | None = None,
        retry_after: float | None = None,
        request_id: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.reason_code = reason_code
        self.details = details
        self.retry_after = retry_after
        self.request_id = request_id

        summary = f"HTTP {status_code} {code}"
        if reason_code:
            summary += f" ({reason_code})"
        summary += f": {message}"
        super().__init__(summary)


@dataclass(frozen=True)
class RawHttpResponse:
    """Low-level HTTP response returned by a transport callable."""

    status_code: int
    headers: Mapping[str, str]
    body: bytes


TransportCallable = Callable[
    [str, str, Mapping[str, str], bytes | None, float],
    RawHttpResponse,
]


def utc_now_iso() -> str:
    """Return current UTC time formatted as strict ISO 8601 with millisecond Z suffix."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_iso_utc_ms(value: Any) -> int | None:
    """Parse an ISO 8601 UTC timestamp string (Python 3.10+ compatible) to epoch ms."""
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return int(round(dt.timestamp() * 1000))


def _format_ms_iso(epoch_ms: int) -> str:
    return (
        datetime.fromtimestamp(epoch_ms / 1000.0, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise KhoKeyOfflineError("Invalid base64url segment in offline token.")
    if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in segment):
        raise KhoKeyOfflineError("Offline token contains non-base64url characters.")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(segment + pad)
    except Exception as exc:
        raise KhoKeyOfflineError("Failed to base64url-decode offline token segment.") from exc


def _decode_jws_header_unverified(compact_token: str) -> tuple[str, str]:
    """Extract and validate (alg, kid) from compact JWS header before public-key lookup."""
    parts = compact_token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise KhoKeyOfflineError("Offline token must be a 3-part compact JWS.")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KhoKeyOfflineError("Offline token header is not valid JSON.") from exc
    if not isinstance(header, dict):
        raise KhoKeyOfflineError("Offline token header must be a JSON object.")
    alg = header.get("alg")
    kid = header.get("kid")
    if alg != "EdDSA":
        raise KhoKeyOfflineError(f"Unsupported offline token alg {alg!r}; only EdDSA is allowed.")
    if not isinstance(kid, str) or not kid.strip():
        raise KhoKeyOfflineError("Offline token header missing valid kid.")
    return alg, kid.strip()


def _offline_fingerprint_hash(raw_fingerprint: str) -> str:
    """Compute SHA-256 hex of trimmed, lowercase, whitespace-free deviceFingerprint."""
    normalized = _WHITESPACE_RE.sub("", raw_fingerprint.strip().lower())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def normalize_domain(domain: str) -> str:
    """Validate and normalize a bare hostname (no scheme, path, query, or port)."""
    if not isinstance(domain, str):
        raise KhoKeyConfigError("domain must be a string.")
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned:
        raise KhoKeyConfigError("domain must not be empty.")
    if "://" in cleaned or "/" in cleaned or ":" in cleaned or "?" in cleaned or "#" in cleaned:
        raise KhoKeyConfigError(
            "domain must be a bare hostname without protocol, port, or path."
        )
    if len(cleaned) > 255 or not _CLEAN_DOMAIN_RE.fullmatch(cleaned):
        raise KhoKeyConfigError(f"Invalid domain hostname: {domain!r}.")
    return cleaned


def normalize_feature_code(code: str) -> str:
    """Normalize an internal feature name to lowercase snake_case and validate it."""
    if not isinstance(code, str):
        raise KhoKeyConfigError("featureCode must be a string.")
    normalized = code.strip().lower()
    if not _FEATURE_CODE_RE.fullmatch(normalized):
        raise KhoKeyConfigError(
            "featureCode must be 2-48 lowercase snake_case characters matching ^[a-z][a-z0-9_]*$."
        )
    return normalized


def normalize_base_url(base_url: str) -> str:
    """Validate and normalize the licenses API base URL.

    Accepts either an origin (e.g. https://api.khokey.xyz) or the full
    /api/v1/licenses prefix (e.g. https://api.khokey.xyz/api/v1/licenses).
    Requires HTTPS outside loopback hosts (localhost, 127.0.0.1, ::1).
    """
    if not isinstance(base_url, str) or not base_url.strip():
        raise KhoKeyConfigError("base_url must be a non-empty URL string.")

    raw = base_url.strip()
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()

    if parsed.username is not None or parsed.password is not None:
        raise KhoKeyConfigError("base_url must not contain credentials.")
    if parsed.query or parsed.fragment:
        raise KhoKeyConfigError("base_url must not contain query parameters or fragments.")
    if not hostname:
        raise KhoKeyConfigError("base_url must include a valid host.")
    if scheme == "https":
        pass
    elif scheme == "http" and hostname in _LOOPBACK_HOSTS:
        pass
    else:
        raise KhoKeyConfigError(
            "base_url must use https:// (http:// is allowed only for localhost/127.0.0.1/::1)."
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise KhoKeyConfigError("base_url contains an invalid port.") from exc

    path = parsed.path.rstrip("/")
    if path == "":
        normalized_path = "/api/v1/licenses"
    elif path == "/api/v1/licenses":
        normalized_path = "/api/v1/licenses"
    else:
        raise KhoKeyConfigError(
            "base_url path must be empty or '/api/v1/licenses'."
        )

    host_part = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host_part}:{port}" if port is not None else host_part
    return urllib.parse.urlunsplit((scheme, netloc, normalized_path, "", ""))


def _extract_api_host(normalized_base_url: str) -> str:
    parsed = urllib.parse.urlsplit(normalized_base_url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _validate_product_code(product_code: str) -> str:
    if not isinstance(product_code, str):
        raise KhoKeyConfigError("product_code must be a string.")
    cleaned = product_code.strip()
    if not _PRODUCT_CODE_RE.fullmatch(cleaned):
        raise KhoKeyConfigError(
            "product_code must be 2-32 characters matching ^[a-zA-Z0-9_-]{2,32}$."
        )
    return cleaned


def _validate_license_key(license_key: str) -> str:
    if not isinstance(license_key, str):
        raise KhoKeyConfigError("license_key must be a string.")
    cleaned = license_key.strip()
    if len(cleaned) < 12 or len(cleaned) > 128:
        raise KhoKeyConfigError("license_key length must be between 12 and 128 characters.")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise KhoKeyConfigError("license_key contains invalid control characters.")
    return cleaned


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _is_valid_offline_entitlement_value(value: Any) -> bool:
    if isinstance(value, (bool, str)):
        return True
    if _is_finite_number(value):
        return True
    if isinstance(value, dict):
        return True
    return False


def _parse_retry_after(headers: Mapping[str, str]) -> float | None:
    for key, value in headers.items():
        if key.lower() == "retry-after":
            stripped = value.strip()
            try:
                seconds = float(stripped)
            except ValueError:
                return None
            return seconds if math.isfinite(seconds) and seconds >= 0 else None
    return None


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _is_ssl_error(exc: BaseException) -> bool:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLError):
            return True
        if isinstance(cur, urllib.error.URLError) and isinstance(cur.reason, BaseException):
            if _is_ssl_error(cur.reason):
                return True
        cur = cur.__cause__ or cur.__context__
    return False


def _verify_ed25519_jws(
    *,
    compact_token: str,
    expected_key_id: str,
    public_key_pem: str,
) -> dict[str, Any]:
    """Verify Ed25519 (EdDSA) compact JWS using lazy-imported `cryptography`."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:
        raise KhoKeyOfflineError(
            "Offline Ed25519 verification requires the 'cryptography' library."
        ) from exc

    parts = compact_token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise KhoKeyOfflineError("Offline token must be a 3-part compact JWS.")
    encoded_header, encoded_payload, encoded_sig = parts

    _alg, kid = _decode_jws_header_unverified(compact_token)
    if kid != expected_key_id:
        raise KhoKeyOfflineError("Offline token kid does not match cached trusted signing key.")

    sig_bytes = _b64url_decode(encoded_sig)
    if len(sig_bytes) != 64:
        raise KhoKeyOfflineError("Offline token Ed25519 signature has invalid length.")

    try:
        public_key = load_pem_public_key(public_key_pem.encode("utf-8"))
    except Exception as exc:
        raise KhoKeyOfflineError("Cached Ed25519 public key PEM could not be loaded.") from exc

    if not isinstance(public_key, Ed25519PublicKey):
        raise KhoKeyOfflineError("Cached verification key is not an Ed25519 public key.")

    signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
    try:
        public_key.verify(sig_bytes, signing_input)
    except InvalidSignature as exc:
        raise KhoKeyOfflineError("Offline token Ed25519 signature verification failed.") from exc
    except Exception as exc:
        raise KhoKeyOfflineError("Offline token signature check failed.") from exc

    try:
        claims = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KhoKeyOfflineError("Verified offline token payload is not valid JSON.") from exc
    if not isinstance(claims, dict):
        raise KhoKeyOfflineError("Verified offline token payload must be a JSON object.")
    return claims


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _make_blob(data: bytes) -> tuple[_DataBlob, Any]:
    buf = (ctypes.c_byte * len(data)).from_buffer_copy(data)
    return _DataBlob(len(data), buf), buf


def _load_win32_dpapi() -> tuple[Any, Any]:
    if sys.platform != "win32":
        raise KhoKeySessionStoreError(
            "Windows DPAPI CurrentUser session storage is only available on Windows; "
            "plaintext fallback is disabled."
        )
    try:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except OSError as exc:
        raise KhoKeySessionStoreError(
            "Unable to load Windows DPAPI system libraries (crypt32/kernel32)."
        ) from exc

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def dpapi_protect(data: bytes, *, entropy: bytes = _DPAPI_ENTROPY) -> bytes:
    """Encrypt bytes using Windows DPAPI CurrentUser scope (no plaintext fallback)."""
    if not isinstance(data, bytes) or not data:
        raise KhoKeySessionStoreError("DPAPI input must be non-empty bytes.")
    if not isinstance(entropy, bytes) or not entropy:
        raise KhoKeySessionStoreError("DPAPI entropy must be non-empty bytes.")

    crypt32, kernel32 = _load_win32_dpapi()
    in_blob, _in_buf = _make_blob(data)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DataBlob()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "KHO KEY Session",
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err_code = ctypes.get_last_error()
        raise KhoKeySessionStoreError(f"Windows DPAPI CryptProtectData failed (WinError {err_code}).")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(blob: bytes, *, entropy: bytes = _DPAPI_ENTROPY) -> bytes:
    """Decrypt bytes encrypted by Windows DPAPI CurrentUser scope (no plaintext fallback)."""
    if not isinstance(blob, bytes) or not blob:
        raise KhoKeySessionStoreError("DPAPI ciphertext must be non-empty bytes.")
    if not isinstance(entropy, bytes) or not entropy:
        raise KhoKeySessionStoreError("DPAPI entropy must be non-empty bytes.")

    crypt32, kernel32 = _load_win32_dpapi()
    in_blob, _in_buf = _make_blob(blob)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DataBlob()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err_code = ctypes.get_last_error()
        raise KhoKeySessionStoreError(
            f"Windows DPAPI CryptUnprotectData failed (WinError {err_code})."
        )

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


@dataclass(frozen=True)
class SessionBindingContext:
    """Immutable binding identity that a persisted session file must strictly match."""

    product_code: str
    api_host: str
    device_fingerprint_hash: str
    installation_id: str | None = None
    account_id: str | None = None
    domain: str | None = None

    def normalized(self) -> SessionBindingContext:
        return SessionBindingContext(
            product_code=self.product_code.strip().upper(),
            api_host=self.api_host.strip().lower(),
            device_fingerprint_hash=self.device_fingerprint_hash.strip().lower(),
            installation_id=self.installation_id.strip() if self.installation_id else None,
            account_id=self.account_id.strip().lower() if self.account_id else None,
            domain=self.domain.strip().lower() if self.domain else None,
        )


@dataclass(frozen=True)
class PersistedSessionRecord:
    """Tokens, activation/license IDs, and optional offline cache (never includes licenseKey)."""

    activation_id: str
    activation_token: str = field(repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    license_id: str | None = None
    offline_token: str | None = field(default=None, repr=False)
    offline_key_id: str | None = None
    offline_public_key_pem: str | None = field(default=None, repr=False)
    last_seen: str | None = None

    def __repr__(self) -> str:
        return (
            "PersistedSessionRecord("
            f"activation_id={self.activation_id!r}, "
            f"license_id={self.license_id!r}, "
            f"has_activation_token={bool(self.activation_token)!r}, "
            f"has_refresh_token={bool(self.refresh_token)!r}, "
            f"has_offline_token={bool(self.offline_token)!r}, "
            f"offline_key_id={self.offline_key_id!r}, "
            f"last_seen={self.last_seen!r})"
        )


@runtime_checkable
class SessionStore(Protocol):
    """Protocol for optional encrypted session persistence (single-process managed)."""

    def exists(self) -> bool: ...

    def load(self, expected_context: SessionBindingContext) -> PersistedSessionRecord | None: ...

    def save(self, context: SessionBindingContext, record: PersistedSessionRecord) -> None: ...

    def delete(self) -> None: ...


def _validate_session_file_path(path: str | Path) -> Path:
    if isinstance(path, str):
        raw = path.strip()
        if not raw:
            raise KhoKeyConfigError("Session file path must not be empty.")
        candidate = Path(raw)
    elif isinstance(path, Path):
        candidate = path
    else:
        raise KhoKeyConfigError("Session file path must be a str or pathlib.Path.")

    if not candidate.is_absolute():
        raise KhoKeyConfigError(
            "Session file path must be an absolute path (relative paths are rejected)."
        )
    if ".." in candidate.parts:
        raise KhoKeyConfigError("Session file path must not contain '..' traversal segments.")
    if candidate.is_symlink():
        raise KhoKeyConfigError("Session file path must not be a symlink.")
    if candidate.exists() and candidate.is_dir():
        raise KhoKeyConfigError("Session file path must point to a file, not a directory.")
    return candidate


def _optional_non_empty_str(payload: Mapping[str, Any], key: str) -> str | None:
    raw = payload.get(key)
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise KhoKeySessionStoreError(f"Session payload has invalid {key}.")
    return raw.strip()


class WindowsDpapiSessionStore:
    """Opt-in Windows DPAPI CurrentUser session store with atomic writes.

    Requirements:
    - Windows only (crypt32.dll via stdlib ctypes); fails closed with
      KhoKeySessionStoreError on non-Windows platforms (no plaintext fallback).
    - Requires an absolute file path.
    - Single-process ownership: only one process should read/write a given file.
    - Never stores licenseKey; binds payload to productCode, device fingerprint
      hash, installationId, accountId, domain, and API host.
    """

    def __init__(self, path: str | Path) -> None:
        if sys.platform != "win32":
            raise KhoKeySessionStoreError(
                "WindowsDpapiSessionStore requires Windows DPAPI CurrentUser; "
                "plaintext fallback is not allowed."
            )
        self._path = _validate_session_file_path(path)
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def exists(self) -> bool:
        with self._lock:
            return self._path.is_file() and not self._path.is_symlink()

    def load(self, expected_context: SessionBindingContext) -> PersistedSessionRecord | None:
        expected = expected_context.normalized()
        with self._lock:
            if self._path.is_symlink():
                raise KhoKeySessionStoreError("Refusing to load session from a symlink.")
            if not self._path.exists():
                return None
            if not self._path.is_file():
                raise KhoKeySessionStoreError("Session path is not a regular file.")

            try:
                size = self._path.stat().st_size
                if size <= 0 or size > MAX_SESSION_FILE_BYTES:
                    raise KhoKeySessionStoreError("Session file size is invalid.")
                encrypted = self._path.read_bytes()
            except KhoKeySessionStoreError:
                raise
            except OSError as exc:
                raise KhoKeySessionStoreError(f"Failed to read session file: {exc}") from exc

        plaintext = dpapi_unprotect(encrypted)
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KhoKeySessionStoreError("Decrypted session payload is malformed JSON.") from exc

        if not isinstance(payload, dict):
            raise KhoKeySessionStoreError("Decrypted session payload must be a JSON object.")
        if payload.get("schemaVersion") != _DPAPI_SCHEMA_VERSION:
            raise KhoKeySessionStoreError("Unsupported session file schemaVersion.")
        if "licenseKey" in payload or "license_key" in payload:
            raise KhoKeySessionStoreError("Session payload unexpectedly contains licenseKey.")

        stored_context = SessionBindingContext(
            product_code=str(payload.get("productCode") or ""),
            api_host=str(payload.get("apiHost") or ""),
            device_fingerprint_hash=str(payload.get("deviceFingerprintHash") or ""),
            installation_id=(
                payload.get("installationId")
                if isinstance(payload.get("installationId"), str)
                else None
            ),
            account_id=(
                payload.get("accountId") if isinstance(payload.get("accountId"), str) else None
            ),
            domain=payload.get("domain") if isinstance(payload.get("domain"), str) else None,
        ).normalized()

        if stored_context.product_code != expected.product_code:
            raise KhoKeySessionStoreError("Session binding mismatch: productCode does not match.")
        if stored_context.api_host != expected.api_host:
            raise KhoKeySessionStoreError("Session binding mismatch: API host does not match.")
        if stored_context.device_fingerprint_hash != expected.device_fingerprint_hash:
            raise KhoKeySessionStoreError("Session binding mismatch: device fingerprint does not match.")
        if stored_context.installation_id != expected.installation_id:
            raise KhoKeySessionStoreError("Session binding mismatch: installationId does not match.")
        if stored_context.account_id != expected.account_id:
            raise KhoKeySessionStoreError("Session binding mismatch: accountId does not match.")
        if stored_context.domain != expected.domain:
            raise KhoKeySessionStoreError("Session binding mismatch: domain does not match.")

        activation_id = payload.get("activationId")
        activation_token = payload.get("activationToken")
        if not isinstance(activation_id, str) or not activation_id.strip():
            raise KhoKeySessionStoreError("Session payload missing activationId.")
        if not isinstance(activation_token, str) or not activation_token.strip():
            raise KhoKeySessionStoreError("Session payload missing activationToken.")

        refresh_token = _optional_non_empty_str(payload, "refreshToken")
        license_id = _optional_non_empty_str(payload, "licenseId")
        offline_token = _optional_non_empty_str(payload, "offlineToken")
        offline_key_id = _optional_non_empty_str(payload, "offlineKeyId")
        offline_public_key_pem = _optional_non_empty_str(payload, "offlinePublicKeyPem")
        last_seen = _optional_non_empty_str(payload, "lastSeen")
        if last_seen is not None and _parse_iso_utc_ms(last_seen) is None:
            raise KhoKeySessionStoreError("Session payload has invalid lastSeen timestamp.")

        return PersistedSessionRecord(
            activation_id=activation_id.strip(),
            activation_token=activation_token.strip(),
            refresh_token=refresh_token,
            license_id=license_id,
            offline_token=offline_token,
            offline_key_id=offline_key_id,
            offline_public_key_pem=offline_public_key_pem,
            last_seen=last_seen,
        )

    def save(self, context: SessionBindingContext, record: PersistedSessionRecord) -> None:
        bound = context.normalized()
        if not record.activation_id.strip() or not record.activation_token.strip():
            raise KhoKeySessionStoreError("Cannot persist incomplete activation session.")

        payload: dict[str, Any] = {
            "schemaVersion": _DPAPI_SCHEMA_VERSION,
            "productCode": bound.product_code,
            "apiHost": bound.api_host,
            "deviceFingerprintHash": bound.device_fingerprint_hash,
            "installationId": bound.installation_id,
            "accountId": bound.account_id,
            "domain": bound.domain,
            "activationId": record.activation_id.strip(),
            "activationToken": record.activation_token.strip(),
            "refreshToken": record.refresh_token.strip() if record.refresh_token else None,
            "licenseId": record.license_id.strip() if record.license_id else None,
            "offlineToken": record.offline_token.strip() if record.offline_token else None,
            "offlineKeyId": record.offline_key_id.strip() if record.offline_key_id else None,
            "offlinePublicKeyPem": (
                record.offline_public_key_pem.strip() if record.offline_public_key_pem else None
            ),
            "lastSeen": record.last_seen.strip() if record.last_seen else None,
            "savedAt": utc_now_iso(),
        }
        plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        encrypted = dpapi_protect(plaintext)

        with self._lock:
            if self._path.is_symlink() or (self._path.exists() and self._path.is_dir()):
                raise KhoKeySessionStoreError("Refusing to write session to a symlink or directory.")
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise KhoKeySessionStoreError(
                    f"Failed to prepare session directory: {exc}"
                ) from exc

            tmp_path = self._path.parent / f".{self._path.name}.{uuid.uuid4().hex}.tmp"
            fd: int | None = None
            try:
                fd = os.open(
                    str(tmp_path),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                with os.fdopen(fd, "wb") as handle:
                    fd = None
                    handle.write(encrypted)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(str(tmp_path), str(self._path))
            except OSError as exc:
                raise KhoKeySessionStoreError(
                    f"Failed to atomically save DPAPI session file: {exc}"
                ) from exc
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def delete(self) -> None:
        with self._lock:
            if self._path.is_symlink():
                raise KhoKeySessionStoreError("Refusing to delete a symlink session path.")
            try:
                self._path.unlink(missing_ok=True)
            except OSError as exc:
                raise KhoKeySessionStoreError(
                    f"Failed to delete persisted session file: {exc}"
                ) from exc


@dataclass(frozen=True)
class BindingConfig:
    """Device and runtime binding fields required by KHO KEY policies."""

    device_fingerprint: str
    installation_id: str | None = None
    account_id: str | None = None
    domain: str | None = None
    require_installation_id: bool = False
    require_account_id: bool | None = None
    require_domain_match: bool | None = None

    def validated(self) -> BindingConfig:
        """Return a normalized, validated BindingConfig or raise KhoKeyConfigError."""
        if not isinstance(self.device_fingerprint, str):
            raise KhoKeyConfigError("device_fingerprint must be a string.")
        fp = self.device_fingerprint.strip()
        if len(fp) < 6 or len(fp) > 256:
            raise KhoKeyConfigError("device_fingerprint must be 6-256 characters.")

        inst: str | None = None
        if self.installation_id is not None:
            if not isinstance(self.installation_id, str):
                raise KhoKeyConfigError("installation_id must be a string.")
            inst = self.installation_id.strip() or None
            if inst is not None and len(inst) > 128:
                raise KhoKeyConfigError("installation_id must be at most 128 characters.")
        if self.require_installation_id and not inst:
            raise KhoKeyConfigError("installation_id is required by binding configuration.")

        acct: str | None = None
        if self.account_id is not None:
            if not isinstance(self.account_id, str):
                raise KhoKeyConfigError("account_id must be a string.")
            acct = self.account_id.strip() or None
            if acct is not None and len(acct) > 128:
                raise KhoKeyConfigError("account_id must be at most 128 characters.")
        if self.require_account_id and not acct:
            raise KhoKeyConfigError("account_id is required by binding configuration.")

        dom: str | None = None
        if self.require_domain_match is not False and self.domain is not None and (not isinstance(self.domain, str) or self.domain.strip()):
            dom = normalize_domain(self.domain)
        if self.require_domain_match and not dom:
            raise KhoKeyConfigError("domain is required by binding configuration.")

        return BindingConfig(
            device_fingerprint=fp,
            installation_id=inst,
            account_id=acct,
            domain=dom,
            require_installation_id=bool(self.require_installation_id),
            require_account_id=self.require_account_id,
            require_domain_match=self.require_domain_match,
        )

    def to_payload(self) -> dict[str, str]:
        """Build the binding subset of a JSON request body."""
        payload: dict[str, str] = {"deviceFingerprint": self.device_fingerprint}
        if self.installation_id is not None:
            payload["installationId"] = self.installation_id
        if self.require_account_id is not False and self.account_id is not None:
            payload["accountId"] = self.account_id
        if self.require_domain_match is not False and self.domain is not None:
            payload["domain"] = self.domain
        return payload


@dataclass
class LicenseSession:
    """In-memory activation session; sensitive tokens redacted in repr."""

    product_code: str
    activation_id: str
    activation_token: str = field(repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    license_id: str | None = None
    authorized: bool = True
    paused: bool = False
    offline: bool = False
    in_grace_period: bool = False
    license: dict[str, Any] = field(default_factory=dict)
    activation: dict[str, Any] = field(default_factory=dict)
    offline_policy: dict[str, Any] | None = None
    server_time: str | None = None
    offline_token: str | None = field(default=None, repr=False)
    offline_key_id: str | None = None
    offline_public_key_pem: str | None = field(default=None, repr=False)
    last_seen: str | None = None
    offline_entitlements: dict[str, Any] | None = None

    def __repr__(self) -> str:
        return (
            "LicenseSession("
            f"product_code={self.product_code!r}, "
            f"activation_id={self.activation_id!r}, "
            f"license_id={self.license_id!r}, "
            f"authorized={self.authorized!r}, "
            f"paused={self.paused!r}, "
            f"offline={self.offline!r}, "
            f"in_grace_period={self.in_grace_period!r}, "
            f"has_activation_token={bool(self.activation_token)!r}, "
            f"has_refresh_token={bool(self.refresh_token)!r}, "
            f"has_offline_token={bool(self.offline_token)!r}, "
            f"offline_key_id={self.offline_key_id!r})"
        )


@dataclass(frozen=True)
class QuotaInfo:
    """Quota counters attached to an entitlement."""

    limit: int | float | None
    used: int | float
    remaining: int | float | None
    has_custom_limit: bool = False
    last_adjusted_at: str | None = None


@dataclass(frozen=True)
class Entitlement:
    """Typed effective entitlement parsed from GET /api/v1/licenses/features."""

    feature_code: str
    value_type: str
    effective_value: Any
    quota: QuotaInfo | None
    source: str | None = None
    feature_name: str | None = None
    unit: str | None = None


@dataclass(frozen=True)
class FeaturesResult:
    """Verified runtime entitlements snapshot for a single product."""

    license: dict[str, Any]
    entitlements: Mapping[str, Entitlement]
    signed_envelope: dict[str, Any] | None = None

    def get(self, feature_code: str) -> Entitlement | None:
        try:
            key = normalize_feature_code(feature_code)
        except KhoKeyConfigError:
            return None
        return self.entitlements.get(key)

    def is_enabled(self, feature_code: str) -> bool:
        """Return True strictly when BOOLEAN entitlement exists and effectiveValue is True."""
        ent = self.get(feature_code)
        if ent is None or ent.value_type != "BOOLEAN":
            return False
        return ent.effective_value is True

    def get_int(self, feature_code: str) -> int | None:
        """Return INTEGER effectiveValue (preserving 0), or None when missing/invalid."""
        ent = self.get(feature_code)
        if ent is None or ent.value_type != "INTEGER":
            return None
        return ent.effective_value if _is_non_bool_int(ent.effective_value) else None

    def get_numeric(self, feature_code: str) -> int | float | None:
        """Return NUMERIC effectiveValue (preserving 0 and decimals), or None when invalid."""
        ent = self.get(feature_code)
        if ent is None or ent.value_type != "NUMERIC":
            return None
        return ent.effective_value if _is_finite_number(ent.effective_value) else None

    def get_string(self, feature_code: str) -> str | None:
        ent = self.get(feature_code)
        if ent is None or ent.value_type != "STRING":
            return None
        return ent.effective_value if isinstance(ent.effective_value, str) else None

    def get_json(self, feature_code: str) -> dict[str, Any] | None:
        ent = self.get(feature_code)
        if ent is None or ent.value_type != "JSON":
            return None
        return ent.effective_value if isinstance(ent.effective_value, dict) else None

    def quota_remaining(self, feature_code: str) -> int | float | None:
        """Return quota.remaining if declared, or None if missing/uncapped."""
        ent = self.get(feature_code)
        if ent is None or ent.quota is None:
            return None
        return ent.quota.remaining

    def has_quota(self, feature_code: str, required: int | float = 1) -> bool:
        """Check whether a metered feature has enough remaining quota (fail-closed)."""
        if not _is_finite_number(required) or required < 0:
            return False
        ent = self.get(feature_code)
        if ent is None:
            return False
        if ent.value_type == "BOOLEAN" and ent.effective_value is not True:
            return False
        if ent.quota is None:
            return False
        if ent.quota.limit is None and ent.quota.remaining is None:
            return True
        if _is_finite_number(ent.quota.remaining):
            return ent.quota.remaining >= required
        return False


@dataclass(frozen=True)
class ActivateResult:
    activated: bool
    is_reactivation: bool
    activation_id: str
    activation: dict[str, Any]
    license: dict[str, Any]
    offline_policy: dict[str, Any] | None
    server_time: str | None


@dataclass(frozen=True)
class ValidateResult:
    valid: bool
    in_grace_period: bool
    activation_id: str
    activation: dict[str, Any]
    license: dict[str, Any]
    offline_policy: dict[str, Any] | None
    server_time: str | None
    offline: bool = False


@dataclass(frozen=True)
class RefreshResult:
    refreshed: bool
    in_grace_period: bool
    activation_id: str
    activation: dict[str, Any]
    license: dict[str, Any]
    offline_policy: dict[str, Any] | None
    server_time: str | None


@dataclass(frozen=True)
class DeactivateResult:
    deactivated: bool
    activation: dict[str, Any]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Unconditionally block all HTTP redirects to prevent credential leakage."""

    def http_error_302(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Mapping[str, str],
    ) -> Any:
        raise KhoKeyRedirectError(f"HTTP redirect ({code}) is blocked by KHO KEY SDK.")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Mapping[str, str],
        newurl: str,
    ) -> None:
        raise KhoKeyRedirectError(f"HTTP redirect ({code}) is blocked by KHO KEY SDK.")


class _UrllibTransport:
    """Stdlib urllib transport with TLS verification, redirect blocking, and size cap."""

    def __init__(self, ssl_context: ssl.SSLContext | None = None) -> None:
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPHandler(),
            _NoRedirectHandler(),
        )

    def __call__(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> RawHttpResponse:
        req = urllib.request.Request(url=url, data=body, headers=dict(headers), method=method)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                status = int(resp.status)
                if 300 <= status < 400:
                    raise KhoKeyRedirectError(
                        f"HTTP redirect ({status}) is blocked by KHO KEY SDK."
                    )
                raw = self._read_bounded(resp)
                resp_headers = {k: v for k, v in resp.headers.items()}
                return RawHttpResponse(status_code=status, headers=resp_headers, body=raw)
        except KhoKeyRedirectError:
            raise
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            try:
                if 300 <= status < 400:
                    raise KhoKeyRedirectError(
                        f"HTTP redirect ({status}) is blocked by KHO KEY SDK."
                    ) from exc
                raw = self._read_bounded(exc)
                resp_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
                return RawHttpResponse(status_code=status, headers=resp_headers, body=raw)
            finally:
                exc.close()
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            if _is_ssl_error(exc):
                raise KhoKeyTlsError(f"TLS verification failed: {exc}") from exc
            raise KhoKeyNetworkError(f"Network request failed: {exc}") from exc

    @staticmethod
    def _read_bounded(stream: Any) -> bytes:
        data = stream.read(MAX_RESPONSE_BYTES + 1)
        if len(data) > MAX_RESPONSE_BYTES:
            raise KhoKeyProtocolError(
                f"Response body exceeded maximum allowed size ({MAX_RESPONSE_BYTES} bytes)."
            )
        return data


def _parse_entitlement(item: Any) -> Entitlement | None:
    """Validate and parse a single entitlement object. Returns None if invalid (fail-closed)."""
    if not isinstance(item, dict):
        return None
    raw_code = item.get("featureCode")
    if not isinstance(raw_code, str):
        return None
    try:
        code = normalize_feature_code(raw_code)
    except KhoKeyConfigError:
        return None

    value_type = item.get("valueType")
    if not isinstance(value_type, str) or value_type not in _VALID_VALUE_TYPES:
        return None

    value = item.get("effectiveValue")
    if value_type == "BOOLEAN":
        if not isinstance(value, bool):
            return None
    elif value_type == "INTEGER":
        if not _is_non_bool_int(value):
            return None
    elif value_type == "NUMERIC":
        if not _is_finite_number(value):
            return None
    elif value_type == "STRING":
        if not isinstance(value, str):
            return None
    elif value_type == "JSON":
        if not isinstance(value, dict):
            return None

    quota: QuotaInfo | None = None
    raw_quota = item.get("quota")
    if raw_quota is not None:
        if not isinstance(raw_quota, dict):
            return None
        raw_limit = raw_quota.get("limit")
        raw_used = raw_quota.get("used")
        raw_remaining = raw_quota.get("remaining")

        if raw_limit is not None and not _is_finite_number(raw_limit):
            return None
        if not _is_finite_number(raw_used) or raw_used < 0:
            return None
        if raw_remaining is not None and (not _is_finite_number(raw_remaining) or raw_remaining < 0):
            return None
        if raw_limit is not None and raw_remaining is None:
            return None

        quota = QuotaInfo(
            limit=raw_limit,
            used=raw_used,
            remaining=raw_remaining,
            has_custom_limit=bool(raw_quota.get("hasCustomLimit") is True),
            last_adjusted_at=(
                raw_quota.get("lastAdjustedAt")
                if isinstance(raw_quota.get("lastAdjustedAt"), str)
                else None
            ),
        )

    return Entitlement(
        feature_code=code,
        value_type=value_type,
        effective_value=value,
        quota=quota,
        source=item.get("source") if isinstance(item.get("source"), str) else None,
        feature_name=(
            item.get("featureName") if isinstance(item.get("featureName"), str) else None
        ),
        unit=item.get("unit") if isinstance(item.get("unit"), str) else None,
    )


class KhoKeyClient:
    """Online-first, fail-closed KHO KEY Python SDK client with opt-in DPAPI & Ed25519 offline."""

    def __init__(
        self,
        *,
        product_code: str,
        binding: BindingConfig,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        app_version: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        transport: TransportCallable | None = None,
        clock: Callable[[], str] = utc_now_iso,
        nonce_factory: Callable[[], str] | None = None,
        session_store: SessionStore | None = None,
        session_file: str | Path | None = None,
    ) -> None:
        if session_store is not None and session_file is not None:
            raise KhoKeyConfigError("Provide either session_store or session_file, not both.")

        self._product_code = _validate_product_code(product_code)
        self._binding = binding.validated()
        self._base_url = normalize_base_url(base_url)
        self._origin = _extract_api_host(self._base_url)
        if not _is_finite_number(timeout) or timeout <= 0:
            raise KhoKeyConfigError("timeout must be a positive finite number.")
        self._timeout = float(timeout)
        if app_version is not None:
            if not isinstance(app_version, str) or len(app_version.strip()) > 64:
                raise KhoKeyConfigError("app_version must be a string up to 64 characters.")
            self._app_version: str | None = app_version.strip() or None
        else:
            self._app_version = None

        if session_file is not None:
            self._session_store: SessionStore | None = WindowsDpapiSessionStore(session_file)
        else:
            self._session_store = session_store

        self._transport: TransportCallable = (
            transport if transport is not None else _UrllibTransport(ssl_context=ssl_context)
        )
        self._clock = clock
        self._nonce_factory = nonce_factory if nonce_factory is not None else (lambda: str(uuid.uuid4()))

        self._state_lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._session: LicenseSession | None = None

    @property
    def product_code(self) -> str:
        return self._product_code

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def binding(self) -> BindingConfig:
        return self._binding

    @property
    def session_store(self) -> SessionStore | None:
        return self._session_store

    @property
    def session(self) -> LicenseSession | None:
        with self._state_lock:
            return self._session

    @property
    def is_authorized(self) -> bool:
        """Fail-closed authorization flag reflecting the last verified online or offline state."""
        with self._state_lock:
            return bool(
                self._session is not None
                and self._session.authorized
                and not self._session.paused
                and bool(self._session.activation_token)
            )

    @property
    def offline_entitlements(self) -> dict[str, Any] | None:
        """Verified offline entitlements map when restored offline; None when online or unauthorized."""
        with self._state_lock:
            if (
                self._session is None
                or not self._session.authorized
                or not self._session.offline
                or self._session.offline_entitlements is None
            ):
                return None
            return dict(self._session.offline_entitlements)

    def _binding_context(self) -> SessionBindingContext:
        return SessionBindingContext(
            product_code=self._product_code,
            api_host=self._origin,
            device_fingerprint_hash=_sha256_hex(self._binding.device_fingerprint),
            installation_id=self._binding.installation_id,
            account_id=self._binding.account_id,
            domain=self._binding.domain,
        ).normalized()

    def has_saved_session(self) -> bool:
        """Return True when an opt-in session store is configured and its file exists."""
        return bool(self._session_store is not None and self._session_store.exists())

    def clear_session(self, *, delete_persisted: bool = False) -> None:
        """Clear in-memory session state and optionally delete the persisted session file."""
        with self._state_lock:
            self._session = None
        if delete_persisted and self._session_store is not None:
            self._session_store.delete()

    def _persist_session(self, session: LicenseSession) -> None:
        if self._session_store is None:
            return
        record = PersistedSessionRecord(
            activation_id=session.activation_id,
            activation_token=session.activation_token,
            refresh_token=session.refresh_token,
            license_id=session.license_id,
            offline_token=session.offline_token,
            offline_key_id=session.offline_key_id,
            offline_public_key_pem=session.offline_public_key_pem,
            last_seen=session.last_seen,
        )
        self._session_store.save(self._binding_context(), record)

    def _delete_persisted_session(self) -> None:
        if self._session_store is not None:
            self._session_store.delete()

    def _next_last_seen(
        self,
        *,
        previous_last_seen: str | None,
        server_time: str | None = None,
    ) -> str:
        """Compute monotonic UTC ISO timestamp from previous lastSeen, serverTime, and local clock."""
        candidates: list[int] = []
        for raw in (previous_last_seen, server_time, self._clock()):
            parsed = _parse_iso_utc_ms(raw)
            if parsed is not None:
                candidates.append(parsed)
        if not candidates:
            return utc_now_iso()
        return _format_ms_iso(max(candidates))

    def _fetch_public_verification_key(self, kid: str) -> str:
        """Fetch GET /api/v1/security/public-keys on the same origin and locate trusted Ed25519 key."""
        url = f"{self._origin}/api/v1/security/public-keys"
        data = self._request_url_json("GET", url)
        keys = data.get("keys")
        if not isinstance(keys, list):
            raise KhoKeyProtocolError("Public keys response missing data.keys list.")

        for entry in keys:
            if not isinstance(entry, dict):
                continue
            if entry.get("keyId") != kid:
                continue
            if entry.get("algorithm") != "Ed25519" or entry.get("jwsAlg") != "EdDSA":
                continue
            if entry.get("status") not in _ALLOWED_PUBLIC_KEY_STATUSES:
                continue
            pem = entry.get("publicKeyPem")
            if isinstance(pem, str) and pem.strip():
                return pem.strip()

        raise KhoKeyProtocolError(
            f"Trusted Ed25519 verification key {kid!r} not found at /api/v1/security/public-keys."
        )

    def _resolve_offline_cache_from_online_data(
        self,
        data: Mapping[str, Any],
        *,
        cached_key_id: str | None = None,
        cached_public_key_pem: str | None = None,
    ) -> tuple[str | None, str | None, str | None]:
        """Replace offline cache strictly from the latest online response.

        If data.offlineToken is null/missing or lacks a non-empty token, returns
        (None, None, None) so any previous offline cache is unconditionally wiped.
        Otherwise resolves the matching trusted Ed25519 public key from the same
        origin's GET /api/v1/security/public-keys (reusing cache only if kid matches).
        """
        raw_offline = data.get("offlineToken")
        if not isinstance(raw_offline, dict):
            return None, None, None
        raw_token = raw_offline.get("token")
        if not isinstance(raw_token, str) or not raw_token.strip():
            return None, None, None

        compact_token = raw_token.strip()
        try:
            _alg, kid = _decode_jws_header_unverified(compact_token)
        except KhoKeyOfflineError:
            return None, None, None

        if cached_key_id == kid and cached_public_key_pem:
            return compact_token, kid, cached_public_key_pem

        try:
            public_key_pem = self._fetch_public_verification_key(kid)
        except KhoKeyError:
            # Fail closed for offline cache without breaking the online response.
            return None, None, None
        return compact_token, kid, public_key_pem

    def _verify_offline_session_fallback(self, session: LicenseSession) -> ValidateResult:
        """Verify cached Ed25519 offline token per integration-prompt.ts line 151."""
        if not session.offline_token or not session.offline_key_id or not session.offline_public_key_pem:
            raise KhoKeyOfflineError("No trusted cached offline token and signing key available.")
        if not session.activation_id:
            raise KhoKeyOfflineError("Missing independently saved activationId for offline verification.")
        if not session.license_id:
            raise KhoKeyOfflineError("Missing independently saved licenseId for offline verification.")

        now_iso = self._clock()
        now_ms = _parse_iso_utc_ms(now_iso)
        if now_ms is None:
            raise KhoKeyOfflineError("Client clock did not return a valid UTC ISO 8601 timestamp.")

        last_seen_ms = _parse_iso_utc_ms(session.last_seen)
        if last_seen_ms is None:
            raise KhoKeyOfflineError("Missing trusted lastSeen timestamp for clock rollback protection.")

        claims = _verify_ed25519_jws(
            compact_token=session.offline_token,
            expected_key_id=session.offline_key_id,
            public_key_pem=session.offline_public_key_pem,
        )

        if claims.get("iss") != _OFFLINE_EXPECTED_ISS:
            raise KhoKeyOfflineError("Offline token iss claim is invalid.")

        claim_product = claims.get("productCode")
        if not isinstance(claim_product, str) or claim_product.strip().upper() != self._product_code.upper():
            raise KhoKeyOfflineError("Offline token productCode does not match configured product.")

        claim_act_id = claims.get("activationId")
        if not isinstance(claim_act_id, str) or claim_act_id.strip() != session.activation_id:
            raise KhoKeyOfflineError("Offline token activationId does not match saved activation.")

        claim_sub = claims.get("sub")
        if claim_sub is not None and (not isinstance(claim_sub, str) or claim_sub.strip() != session.activation_id):
            raise KhoKeyOfflineError("Offline token sub does not match saved activation.")

        claim_license_id = claims.get("licenseId")
        if not isinstance(claim_license_id, str) or claim_license_id.strip() != session.license_id:
            raise KhoKeyOfflineError("Offline token licenseId does not match saved license.")

        claim_status = claims.get("licenseStatus")
        if not isinstance(claim_status, str) or claim_status not in _OFFLINE_ALLOWED_STATUSES:
            raise KhoKeyOfflineError(
                f"Offline token licenseStatus {claim_status!r} is not eligible for offline use."
            )

        claim_fp_hash = claims.get("deviceFingerprintHash")
        if not isinstance(claim_fp_hash, str) or not claim_fp_hash.strip():
            raise KhoKeyOfflineError("Offline token missing deviceFingerprintHash.")
        expected_fp_hash = _offline_fingerprint_hash(self._binding.device_fingerprint)
        if not hmac.compare_digest(expected_fp_hash, claim_fp_hash.strip().lower()):
            raise KhoKeyOfflineError("Offline token deviceFingerprintHash does not match this device.")

        raw_iat = claims.get("iat")
        raw_nbf = claims.get("nbf")
        raw_exp = claims.get("exp")
        raw_valid_until = claims.get("offlineValidUntil")
        raw_skew = claims.get("maxClockSkewMinutes")

        if not _is_finite_number(raw_iat) or raw_iat <= 0:
            raise KhoKeyOfflineError("Offline token missing valid iat.")
        if not _is_finite_number(raw_nbf) or raw_nbf <= 0:
            raise KhoKeyOfflineError("Offline token missing valid nbf.")
        if not _is_finite_number(raw_exp) or raw_exp <= 0:
            raise KhoKeyOfflineError("Offline token missing valid exp.")
        valid_until_ms = _parse_iso_utc_ms(raw_valid_until)
        if valid_until_ms is None:
            raise KhoKeyOfflineError("Offline token missing valid offlineValidUntil.")
        if not _is_finite_number(raw_skew) or raw_skew < 0:
            raise KhoKeyOfflineError("Offline token missing valid maxClockSkewMinutes.")

        iat_ms = int(raw_iat * 1000)
        nbf_ms = int(raw_nbf * 1000)
        exp_ms = int(raw_exp * 1000)
        skew_ms = int(raw_skew * 60 * 1000)

        if now_ms + skew_ms < iat_ms:
            raise KhoKeyOfflineError(
                "Clock rollback detected beyond maxClockSkewMinutes relative to token iat."
            )
        if now_ms + skew_ms < last_seen_ms:
            raise KhoKeyOfflineError(
                "Clock rollback detected beyond maxClockSkewMinutes relative to lastSeen."
            )
        if now_ms + skew_ms < nbf_ms:
            raise KhoKeyOfflineError("Offline token is not yet valid (nbf).")
        if now_ms >= exp_ms or now_ms >= valid_until_ms:
            raise KhoKeyOfflineError("Offline token has expired; online validation is required.")

        raw_entitlements = claims.get("entitlements")
        if not isinstance(raw_entitlements, dict):
            raise KhoKeyOfflineError("Offline token missing verified entitlements map.")

        verified_entitlements: dict[str, Any] = {}
        for raw_code, raw_val in raw_entitlements.items():
            if not isinstance(raw_code, str):
                raise KhoKeyOfflineError("Offline token contains non-string feature code.")
            try:
                norm_code = normalize_feature_code(raw_code)
            except KhoKeyConfigError as exc:
                raise KhoKeyOfflineError(
                    f"Offline token contains invalid feature code {raw_code!r}."
                ) from exc
            if not _is_valid_offline_entitlement_value(raw_val):
                raise KhoKeyOfflineError(
                    f"Offline token contains invalid value for feature {norm_code!r}."
                )
            verified_entitlements[norm_code] = raw_val

        in_grace = bool(claim_status == "GRACE_PERIOD" or claims.get("inGracePeriod") is True)
        next_last_seen = _format_ms_iso(max(last_seen_ms, now_ms))

        license_summary: dict[str, Any] = {
            "licenseId": claim_license_id.strip(),
            "maskedKey": claims.get("maskedKey"),
            "productCode": claim_product.strip(),
            "planCode": claims.get("planCode"),
            "status": claim_status,
        }
        activation_summary: dict[str, Any] = {
            "id": session.activation_id,
            "productCode": claim_product.strip(),
            "deviceId": claims.get("deviceId"),
            "status": "ACTIVE",
        }

        updated = LicenseSession(
            product_code=self._product_code,
            activation_id=session.activation_id,
            activation_token=session.activation_token,
            refresh_token=session.refresh_token,
            license_id=session.license_id,
            authorized=True,
            paused=False,
            offline=True,
            in_grace_period=in_grace,
            license=license_summary,
            activation=activation_summary,
            offline_policy=None,
            server_time=None,
            offline_token=session.offline_token,
            offline_key_id=session.offline_key_id,
            offline_public_key_pem=session.offline_public_key_pem,
            last_seen=next_last_seen,
            offline_entitlements=dict(verified_entitlements),
        )
        if next_last_seen != session.last_seen:
            self._persist_session(updated)
        with self._state_lock:
            self._session = updated

        return ValidateResult(
            valid=True,
            in_grace_period=in_grace,
            activation_id=session.activation_id,
            activation=activation_summary,
            license=license_summary,
            offline_policy=None,
            server_time=None,
            offline=True,
        )

    def restore_session(
        self,
        *,
        auto_refresh: bool = True,
        allow_offline: bool = False,
    ) -> ValidateResult | None:
        """Load an opt-in persisted session and validate it online (with optional offline fallback).

        - Returns None if no session store is configured or no session file exists.
        - Decrypts and verifies binding context (productCode, device fingerprint,
          installationId, accountId, domain, API host) without plaintext fallback.
        - Never marks the session authorized before online validation (or verified
          opt-in offline fallback) succeeds.
        - When allow_offline=True, ONLY falls back to Ed25519 offline verification
          on connectivity loss or timeout during the initial online /validate call.
          Never falls back on TLS errors, HTTP errors, redirects, JSON/protocol
          errors, or errors during /refresh.
        - Never automatically activates on failure.
        """
        if self._session_store is None:
            return None

        record = self._session_store.load(self._binding_context())
        if record is None:
            return None

        restored = LicenseSession(
            product_code=self._product_code,
            activation_id=record.activation_id,
            activation_token=record.activation_token,
            refresh_token=record.refresh_token,
            license_id=record.license_id,
            authorized=False,
            paused=False,
            offline=False,
            in_grace_period=False,
            offline_token=record.offline_token,
            offline_key_id=record.offline_key_id,
            offline_public_key_pem=record.offline_public_key_pem,
            last_seen=record.last_seen,
            offline_entitlements=None,
        )
        with self._state_lock:
            self._session = restored

        try:
            return self._validate_once()
        except KhoKeyApiError as exc:
            if not auto_refresh or exc.status_code != 401:
                raise
            with self._state_lock:
                has_refresh = bool(self._session is not None and self._session.refresh_token)
            if not has_refresh:
                raise
            # Refresh + retry validate strictly online (never offline fallback during refresh).
            self.refresh()
            return self._validate_once()
        except KhoKeyNetworkError as exc:
            if not allow_offline or isinstance(exc, (KhoKeyTlsError, KhoKeyRedirectError)):
                raise
            try:
                return self._verify_offline_session_fallback(restored)
            except KhoKeyError:
                self._mark_unauthorized_locked()
                raise

    def _fresh_security_fields(self) -> dict[str, str]:
        nonce = self._nonce_factory()
        timestamp = self._clock()
        if not isinstance(nonce, str) or not nonce.strip():
            raise KhoKeyConfigError("nonce_factory must return a non-empty string.")
        if not isinstance(timestamp, str) or not timestamp.strip():
            raise KhoKeyConfigError("clock must return a non-empty UTC ISO 8601 string.")
        return {
            "nonce": nonce.strip(),
            "clientTimestamp": timestamp.strip(),
        }

    def _check_product_match(self, payload_product_code: Any, field_name: str) -> None:
        if not isinstance(payload_product_code, str) or not payload_product_code.strip():
            raise KhoKeyProtocolError(f"Missing or invalid {field_name} in server response.")
        if payload_product_code.strip().upper() != self._product_code.upper():
            raise KhoKeyProtocolError(
                f"Product mismatch in response ({field_name} does not match configured product_code)."
            )

    def _request_url_json(
        self,
        method: str,
        url: str,
        *,
        payload: dict[str, Any] | None = None,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "khokey-python-sdk/1.0",
        }
        raw_body: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
            raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if bearer_token is not None:
            headers["Authorization"] = f"Bearer {bearer_token}"

        resp = self._transport(method, url, headers, raw_body, self._timeout)
        if 300 <= resp.status_code < 400:
            raise KhoKeyRedirectError(
                f"HTTP redirect ({resp.status_code}) is blocked by KHO KEY SDK."
            )

        parsed_json: Any = None
        if resp.body:
            try:
                parsed_json = json.loads(resp.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                if 200 <= resp.status_code < 300:
                    raise KhoKeyProtocolError("Server returned non-JSON success response.") from exc
                parsed_json = None

        if not (200 <= resp.status_code < 300):
            raise self._build_api_error(resp, parsed_json)

        if not isinstance(parsed_json, dict):
            raise KhoKeyProtocolError("Server response must be a JSON object.")
        if parsed_json.get("success") is not True:
            raise KhoKeyProtocolError("Server response missing success=true.")
        data = parsed_json.get("data")
        if not isinstance(data, dict):
            raise KhoKeyProtocolError("Server response missing data object.")
        return data

    def _request_json(
        self,
        method: str,
        endpoint: str,
        *,
        payload: dict[str, Any] | None = None,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        return self._request_url_json(
            method,
            f"{self._base_url}{endpoint}",
            payload=payload,
            bearer_token=bearer_token,
        )

    @staticmethod
    def _build_api_error(resp: RawHttpResponse, parsed_json: Any) -> KhoKeyApiError:
        code = "HTTP_ERROR"
        message = f"Request failed with HTTP {resp.status_code}."
        reason_code: str | None = None
        details: dict[str, Any] | None = None
        request_id = _get_header_ci(resp.headers, "x-request-id")

        if isinstance(parsed_json, dict):
            err_obj = parsed_json.get("error")
            if isinstance(err_obj, dict):
                if isinstance(err_obj.get("code"), str) and err_obj["code"].strip():
                    code = err_obj["code"].strip()
                if isinstance(err_obj.get("message"), str) and err_obj["message"].strip():
                    message = err_obj["message"].strip()
                raw_details = err_obj.get("details")
                if isinstance(raw_details, dict):
                    details = raw_details
                    raw_reason = raw_details.get("reasonCode")
                    if isinstance(raw_reason, str) and raw_reason.strip():
                        reason_code = raw_reason.strip()
            meta_obj = parsed_json.get("meta")
            if isinstance(meta_obj, dict) and isinstance(meta_obj.get("requestId"), str):
                request_id = meta_obj["requestId"]

        return KhoKeyApiError(
            status_code=resp.status_code,
            code=code,
            message=message,
            reason_code=reason_code,
            details=details,
            retry_after=_parse_retry_after(resp.headers),
            request_id=request_id,
        )

    def _apply_access_error_policy(
        self,
        err: KhoKeyApiError,
        *,
        allow_keep_on_self_deactivate_disabled: bool = False,
    ) -> None:
        """Update in-memory and persisted session state on HTTP denial (fail-closed)."""
        should_delete_file = False
        session_to_persist: LicenseSession | None = None

        with self._state_lock:
            if self._session is None:
                return
            reason = err.reason_code
            if err.status_code == 401 and reason == "REFRESH_TOKEN_REUSE_DETECTED":
                self._session = None
                should_delete_file = True
            elif err.status_code == 403:
                if allow_keep_on_self_deactivate_disabled and reason == "SELF_DEACTIVATE_DISABLED":
                    return
                if reason in _CLEAR_SESSION_403_REASONS:
                    self._session = None
                    should_delete_file = True
                else:
                    # Keep session reference for online re-check after renewal,
                    # but immediately invalidate all offline cache in RAM and on disk.
                    self._session.authorized = False
                    self._session.paused = True
                    self._session.offline = False
                    self._session.offline_entitlements = None
                    self._session.offline_token = None
                    self._session.offline_key_id = None
                    self._session.offline_public_key_pem = None
                    session_to_persist = self._session
            elif err.status_code in (401, 404, 409):
                self._session.authorized = False
                self._session.offline = False
                self._session.offline_entitlements = None
                if self._session.offline_token is not None:
                    self._session.offline_token = None
                    self._session.offline_key_id = None
                    self._session.offline_public_key_pem = None
                    session_to_persist = self._session

        if should_delete_file:
            self._delete_persisted_session()
        elif session_to_persist is not None and self._session_store is not None and self._session_store.exists():
            self._persist_session(session_to_persist)

    def _mark_unauthorized_locked(self) -> None:
        with self._state_lock:
            if self._session is not None:
                self._session.authorized = False
                self._session.offline = False
                self._session.offline_entitlements = None

    def _require_session(self) -> LicenseSession:
        with self._state_lock:
            if self._session is None or not self._session.activation_token:
                raise KhoKeyConfigError("No active license session in memory; call activate() first.")
            return self._session

    def activate(
        self,
        license_key: str,
        *,
        device_name: str | None = None,
        platform: str | None = None,
        os_name: str | None = None,
        os_version: str | None = None,
        client_public_key: str | None = None,
    ) -> ActivateResult:
        """Activate a license key online via POST /api/v1/licenses/activate.

        If an opt-in session_store is configured, atomically persists the
        encrypted session (never the licenseKey) along with any trusted offline
        token, matching signing key, and monotonic lastSeen timestamp.
        """
        cleaned_key = _validate_license_key(license_key)
        body: dict[str, Any] = {
            "productCode": self._product_code,
            "licenseKey": cleaned_key,
            **self._binding.to_payload(),
            **self._fresh_security_fields(),
        }
        if device_name is not None:
            body["deviceName"] = device_name.strip()
        if platform is not None:
            body["platform"] = platform.strip()
        if os_name is not None:
            body["osName"] = os_name.strip()
        if os_version is not None:
            body["osVersion"] = os_version.strip()
        if self._app_version is not None:
            body["appVersion"] = self._app_version
        if client_public_key is not None:
            body["clientPublicKey"] = client_public_key.strip()

        data = self._request_json("POST", "/activate", payload=body)

        if data.get("activated") is not True:
            raise KhoKeyProtocolError("Activation response missing data.activated=true.")

        activation_token = data.get("activationToken")
        refresh_token = data.get("refreshToken")
        activation = data.get("activation")
        license_info = data.get("license")

        if not isinstance(activation_token, str) or not activation_token.strip():
            raise KhoKeyProtocolError("Activation response missing data.activationToken.")
        if not isinstance(refresh_token, str) or not refresh_token.strip():
            raise KhoKeyProtocolError("Activation response missing data.refreshToken.")
        if not isinstance(activation, dict):
            raise KhoKeyProtocolError("Activation response missing data.activation object.")
        activation_id = activation.get("id")
        if not isinstance(activation_id, str) or not activation_id.strip():
            raise KhoKeyProtocolError("Activation response missing data.activation.id.")
        if not isinstance(license_info, dict):
            raise KhoKeyProtocolError("Activation response missing data.license object.")

        self._check_product_match(license_info.get("productCode"), "data.license.productCode")
        if "productCode" in activation:
            self._check_product_match(activation.get("productCode"), "data.activation.productCode")

        raw_license_id = license_info.get("licenseId")
        license_id = (
            raw_license_id.strip()
            if isinstance(raw_license_id, str) and raw_license_id.strip()
            else None
        )

        offline_policy = data.get("offlinePolicy") if isinstance(data.get("offlinePolicy"), dict) else None
        server_time = data.get("serverTime") if isinstance(data.get("serverTime"), str) else None

        with self._state_lock:
            prev_last_seen = self._session.last_seen if self._session is not None else None
            prev_kid = self._session.offline_key_id if self._session is not None else None
            prev_pem = self._session.offline_public_key_pem if self._session is not None else None

        offline_token, offline_kid, offline_pem = self._resolve_offline_cache_from_online_data(
            data,
            cached_key_id=prev_kid,
            cached_public_key_pem=prev_pem,
        )
        last_seen = self._next_last_seen(previous_last_seen=prev_last_seen, server_time=server_time)

        session = LicenseSession(
            product_code=self._product_code,
            activation_id=activation_id.strip(),
            activation_token=activation_token.strip(),
            refresh_token=refresh_token.strip(),
            license_id=license_id,
            authorized=True,
            paused=False,
            offline=False,
            in_grace_period=False,
            license=dict(license_info),
            activation=dict(activation),
            offline_policy=dict(offline_policy) if offline_policy is not None else None,
            server_time=server_time,
            offline_token=offline_token,
            offline_key_id=offline_kid,
            offline_public_key_pem=offline_pem,
            last_seen=last_seen,
            offline_entitlements=None,
        )
        self._persist_session(session)
        with self._state_lock:
            self._session = session

        return ActivateResult(
            activated=True,
            is_reactivation=bool(data.get("isReActivation") is True),
            activation_id=session.activation_id,
            activation=dict(activation),
            license=dict(license_info),
            offline_policy=dict(offline_policy) if offline_policy is not None else None,
            server_time=server_time,
        )

    def _validate_once(self) -> ValidateResult:
        session = self._require_session()
        expected_activation_id = session.activation_id
        bearer = session.activation_token
        prev_last_seen = session.last_seen
        prev_kid = session.offline_key_id
        prev_pem = session.offline_public_key_pem

        body: dict[str, Any] = {
            **self._binding.to_payload(),
            **self._fresh_security_fields(),
        }
        if self._app_version is not None:
            body["appVersion"] = self._app_version

        try:
            data = self._request_json("POST", "/validate", payload=body, bearer_token=bearer)
        except KhoKeyApiError as exc:
            self._apply_access_error_policy(exc)
            raise
        except (KhoKeyNetworkError, KhoKeyProtocolError):
            self._mark_unauthorized_locked()
            raise

        if data.get("valid") is not True:
            self._mark_unauthorized_locked()
            raise KhoKeyProtocolError("Validation response missing data.valid=true.")

        activation = data.get("activation")
        license_info = data.get("license")
        if not isinstance(activation, dict) or not isinstance(license_info, dict):
            self._mark_unauthorized_locked()
            raise KhoKeyProtocolError("Validation response missing activation or license object.")

        returned_act_id = activation.get("id")
        if not isinstance(returned_act_id, str) or returned_act_id.strip() != expected_activation_id:
            self._mark_unauthorized_locked()
            raise KhoKeyProtocolError(
                "Validation response activation.id does not match the active session."
            )

        try:
            self._check_product_match(license_info.get("productCode"), "data.license.productCode")
            if "productCode" in activation:
                self._check_product_match(
                    activation.get("productCode"), "data.activation.productCode"
                )
        except KhoKeyProtocolError:
            self._mark_unauthorized_locked()
            raise

        raw_license_id = license_info.get("licenseId")
        license_id = (
            raw_license_id.strip()
            if isinstance(raw_license_id, str) and raw_license_id.strip()
            else session.license_id
        )

        in_grace = bool(data.get("inGracePeriod") is True)
        offline_policy = data.get("offlinePolicy") if isinstance(data.get("offlinePolicy"), dict) else None
        server_time = data.get("serverTime") if isinstance(data.get("serverTime"), str) else None

        offline_token, offline_kid, offline_pem = self._resolve_offline_cache_from_online_data(
            data,
            cached_key_id=prev_kid,
            cached_public_key_pem=prev_pem,
        )
        last_seen = self._next_last_seen(previous_last_seen=prev_last_seen, server_time=server_time)

        updated_to_persist: LicenseSession | None = None
        with self._state_lock:
            if self._session is not None and self._session.activation_id == expected_activation_id:
                self._session.license_id = license_id
                self._session.authorized = True
                self._session.paused = False
                self._session.offline = False
                self._session.offline_entitlements = None
                self._session.in_grace_period = in_grace
                self._session.activation = dict(activation)
                self._session.license = dict(license_info)
                self._session.offline_policy = (
                    dict(offline_policy) if offline_policy is not None else None
                )
                self._session.server_time = server_time
                self._session.offline_token = offline_token
                self._session.offline_key_id = offline_kid
                self._session.offline_public_key_pem = offline_pem
                self._session.last_seen = last_seen
                updated_to_persist = self._session

        if updated_to_persist is not None:
            self._persist_session(updated_to_persist)

        return ValidateResult(
            valid=True,
            in_grace_period=in_grace,
            activation_id=expected_activation_id,
            activation=dict(activation),
            license=dict(license_info),
            offline_policy=dict(offline_policy) if offline_policy is not None else None,
            server_time=server_time,
            offline=False,
        )

    def validate(self, *, auto_refresh: bool = False) -> ValidateResult:
        """Validate the active session online via POST /api/v1/licenses/validate.

        Uses Authorization: Bearer <activationToken> and never sends licenseKey.
        When auto_refresh=True and the server returns HTTP 401 while a refresh
        token is available, refreshes once (serialized) and retries validate at
        most once. Never falls back offline.
        """
        try:
            return self._validate_once()
        except KhoKeyApiError as exc:
            if not auto_refresh or exc.status_code != 401:
                raise
            with self._state_lock:
                has_refresh = bool(self._session is not None and self._session.refresh_token)
            if not has_refresh:
                raise
            self.refresh()
            return self._validate_once()

    def refresh(self) -> RefreshResult:
        """Rotate activationToken and refreshToken via POST /api/v1/licenses/refresh.

        Serialized with a lock so only one refresh runs at a time. The current
        refreshToken is retired in memory AND any persisted session file is
        deleted BEFORE the HTTP call so the old token can never be replayed
        even if the request times out or the process crashes. On success, the
        rotated session (with replaced offline cache) is atomically saved.
        """
        with self._refresh_lock:
            with self._state_lock:
                session = self._session
                if session is None:
                    raise KhoKeyConfigError("No active license session in memory; call activate() first.")
                if not session.refresh_token:
                    session.authorized = False
                    raise KhoKeyConfigError(
                        "No unused refresh token available; re-activation is required."
                    )
                expected_activation_id = session.activation_id
                prev_license_id = session.license_id
                prev_last_seen = session.last_seen
                prev_kid = session.offline_key_id
                prev_pem = session.offline_public_key_pem
                consumed_refresh_token = session.refresh_token
                # Retire single-use refresh token in memory immediately before sending.
                session.refresh_token = None

            # Delete old persisted session file BEFORE sending /refresh to prevent replay after timeout.
            self._delete_persisted_session()

            body: dict[str, Any] = {
                "refreshToken": consumed_refresh_token,
                **self._binding.to_payload(),
                **self._fresh_security_fields(),
            }
            if self._app_version is not None:
                body["appVersion"] = self._app_version

            try:
                data = self._request_json("POST", "/refresh", payload=body)
            except KhoKeyApiError as exc:
                self._apply_access_error_policy(exc)
                raise
            except (KhoKeyNetworkError, KhoKeyProtocolError):
                self._mark_unauthorized_locked()
                raise

            if data.get("refreshed") is not True:
                self._mark_unauthorized_locked()
                raise KhoKeyProtocolError("Refresh response missing data.refreshed=true.")

            next_activation_token = data.get("activationToken")
            next_refresh_token = data.get("refreshToken")
            activation = data.get("activation")
            license_info = data.get("license")

            if not isinstance(next_activation_token, str) or not next_activation_token.strip():
                self._mark_unauthorized_locked()
                raise KhoKeyProtocolError("Refresh response missing data.activationToken.")
            if not isinstance(next_refresh_token, str) or not next_refresh_token.strip():
                self._mark_unauthorized_locked()
                raise KhoKeyProtocolError("Refresh response missing data.refreshToken.")
            if not isinstance(activation, dict) or not isinstance(license_info, dict):
                self._mark_unauthorized_locked()
                raise KhoKeyProtocolError("Refresh response missing activation or license object.")

            returned_act_id = activation.get("id")
            if not isinstance(returned_act_id, str) or returned_act_id.strip() != expected_activation_id:
                self._mark_unauthorized_locked()
                raise KhoKeyProtocolError(
                    "Refresh response activation.id does not match the active session."
                )

            try:
                self._check_product_match(
                    license_info.get("productCode"), "data.license.productCode"
                )
                if "productCode" in activation:
                    self._check_product_match(
                        activation.get("productCode"), "data.activation.productCode"
                    )
            except KhoKeyProtocolError:
                self._mark_unauthorized_locked()
                raise

            raw_license_id = license_info.get("licenseId")
            license_id = (
                raw_license_id.strip()
                if isinstance(raw_license_id, str) and raw_license_id.strip()
                else prev_license_id
            )

            in_grace = bool(data.get("inGracePeriod") is True)
            offline_policy = (
                data.get("offlinePolicy") if isinstance(data.get("offlinePolicy"), dict) else None
            )
            server_time = data.get("serverTime") if isinstance(data.get("serverTime"), str) else None

            offline_token, offline_kid, offline_pem = self._resolve_offline_cache_from_online_data(
                data,
                cached_key_id=prev_kid,
                cached_public_key_pem=prev_pem,
            )
            last_seen = self._next_last_seen(previous_last_seen=prev_last_seen, server_time=server_time)

            updated_session = LicenseSession(
                product_code=self._product_code,
                activation_id=expected_activation_id,
                activation_token=next_activation_token.strip(),
                refresh_token=next_refresh_token.strip(),
                license_id=license_id,
                authorized=True,
                paused=False,
                offline=False,
                in_grace_period=in_grace,
                activation=dict(activation),
                license=dict(license_info),
                offline_policy=dict(offline_policy) if offline_policy is not None else None,
                server_time=server_time,
                offline_token=offline_token,
                offline_key_id=offline_kid,
                offline_public_key_pem=offline_pem,
                last_seen=last_seen,
                offline_entitlements=None,
            )
            try:
                self._persist_session(updated_session)
            except KhoKeySessionStoreError:
                self._mark_unauthorized_locked()
                raise

            with self._state_lock:
                if self._session is None or self._session.activation_id != expected_activation_id:
                    raise KhoKeyProtocolError("Session changed unexpectedly during refresh.")
                self._session = updated_session

            return RefreshResult(
                refreshed=True,
                in_grace_period=in_grace,
                activation_id=expected_activation_id,
                activation=dict(activation),
                license=dict(license_info),
                offline_policy=dict(offline_policy) if offline_policy is not None else None,
                server_time=server_time,
            )

    def features(self) -> FeaturesResult:
        """Fetch verified runtime entitlements online via GET /api/v1/licenses/features.

        Refuses to call online /features when the current session is in offline mode
        (read `client.offline_entitlements` instead while offline).
        """
        session = self._require_session()
        if session.offline:
            raise KhoKeyOfflineError(
                "Session is in offline mode; use client.offline_entitlements instead of calling online /features."
            )
        bearer = session.activation_token

        try:
            data = self._request_json("GET", "/features", bearer_token=bearer)
        except KhoKeyApiError as exc:
            self._apply_access_error_policy(exc)
            raise
        except (KhoKeyNetworkError, KhoKeyProtocolError):
            self._mark_unauthorized_locked()
            raise

        license_info = data.get("license")
        raw_entitlements = data.get("entitlements")
        if not isinstance(license_info, dict) or not isinstance(raw_entitlements, list):
            raise KhoKeyProtocolError("Features response missing license or entitlements list.")

        self._check_product_match(license_info.get("productCode"), "data.license.productCode")

        parsed: dict[str, Entitlement] = {}
        for item in raw_entitlements:
            ent = _parse_entitlement(item)
            if ent is not None:
                parsed[ent.feature_code] = ent

        signed_envelope = (
            dict(data["signedEnvelope"]) if isinstance(data.get("signedEnvelope"), dict) else None
        )
        return FeaturesResult(
            license=dict(license_info),
            entitlements=parsed,
            signed_envelope=signed_envelope,
        )

    def deactivate(self, *, reason: str | None = None) -> DeactivateResult:
        """Deactivate the current device via POST /api/v1/licenses/deactivate.

        Deletes the persisted session file and clears in-memory state on success.
        """
        session = self._require_session()
        bearer = session.activation_token
        body: dict[str, Any] = {}
        if reason is not None:
            cleaned_reason = reason.strip()
            if len(cleaned_reason) > 200:
                raise KhoKeyConfigError("reason must be at most 200 characters.")
            if cleaned_reason:
                body["reason"] = cleaned_reason

        try:
            data = self._request_json("POST", "/deactivate", payload=body, bearer_token=bearer)
        except KhoKeyApiError as exc:
            self._apply_access_error_policy(exc, allow_keep_on_self_deactivate_disabled=True)
            raise

        if data.get("deactivated") is not True:
            raise KhoKeyProtocolError("Deactivate response missing data.deactivated=true.")
        activation = data.get("activation")
        if not isinstance(activation, dict):
            raise KhoKeyProtocolError("Deactivate response missing data.activation object.")

        self.clear_session(delete_persisted=True)
        return DeactivateResult(deactivated=True, activation=dict(activation))
