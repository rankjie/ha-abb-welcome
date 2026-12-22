"""ABB Welcome cloud-portal pairing client.

Implements the pairing flow that was verified end-to-end on 2026-04-16
against api.eu.mybuildings.abb.com and a local ABB Welcome IP gateway.

Flow:
  1. Generate RSA keypair + CSR (CN=portal_username).
  2. POST /certificate/request (JSON, HTTP Digest auth) -> signed cert.
  3. Compute SHA-1 fingerprint, GRUU (first 5 chars lowercase),
     SIP username (= portal_username + "_" + GRUU), and own_portal_uuid
     (extracted from the cert SAN).
  4. App-managed devices only: GET /event?type=...discovery using mutual
     TLS with the new cert and decode the base64 JSON payload, a map of
     portal UUID -> {type, name}.  The device to pair is one of the
     PAIRABLE_CLIENT_TYPES entries.
  5. POST /event with type=...welcome.connect, destination=[gateway_uuid],
     source=own_uuid, plus client-side id+timestamp.  Payload content does
     not affect the integrity code — the gateway re-derives it from the
     cert it received via mTLS.
  6. Compute the integrity code:
        decorated = ":".join(sha1[i:i+2] for i in range(0, 40, 2))   # uppercase
        rand_str  = f"{rand:04d}"      # any value 0000..9999
        hhhh      = MD5(rand_str + ":" + decorated).hexdigest().upper()[:4]
        code      = rand_str + hhhh    # 8 hex chars (display: "NNNN HHHH")
     The gateway form accepts the 8-char form (spaces stripped client-side).
  7. User opens gateway web admin -> App Management -> Handle pending
     -> sets permissions -> types the integrity code.
  8. Gateway pushes a com.abb.ispf.event.welcome.acl-update event addressed
     to our UUID.  Poll /event?type=...acl-update without a portal_client
     filter.  For app-managed devices, alternate with the official app's
     Wi-Fi panel query, portal_client=<device uuid>&newer_than=<timestamp>,
     which filters on the event sender.
  9. Decode the event payload (base64): line 0 is base64 of an
     RSA-PKCS1v15-encrypted SIP password, lines 1+ are an INI config
     describing network domain, outdoor stations, and SIP users.
"""

from __future__ import annotations

import base64
import configparser
import hashlib
import json as _json
import logging
import random
import re
import tempfile
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from .const import (
    CLIENT_TYPE,
    DEFAULT_PORTAL_URL,
    EVENT_TYPE_ACL_UPDATE,
    EVENT_TYPE_CONNECT,
    EVENT_TYPE_DISCOVERY,
    GEO_URL,
    PAIRABLE_CLIENT_TYPES,
)
from .redaction import get_redacting_logger
from .text import decode_gateway_text, repair_utf8_mojibake

_LOGGER = get_redacting_logger(__name__)

DEFAULT_TIMEOUT = 30

# All log messages from this module are prefixed with [abb] so users can grep
# Home Assistant logs easily.  Use `_log(level, msg, *args)` to keep the prefix
# consistent across the file.
LOG_PREFIX = "[abb] "


def _log(level: int, msg: str, *args: Any) -> None:
    _LOGGER.log(level, LOG_PREFIX + msg, *args)


# ---------------------------------------------------------------------------
# HTTP diagnostic logging.  Every outbound request in this module funnels
# through ``_http_trace`` so a single ``logging.getLogger("custom_components."
# "abb_welcome.portal").setLevel(DEBUG)`` produces a complete request/response
# capture for every call (gateway CGI, MyBuildings portal, GEO).
# ---------------------------------------------------------------------------

_TRUNCATE_LIMIT = 800
_REDACT_JSON_RE = re.compile(
    r'("(?:password|securitycode|client-csr|client-certificate|certificate|'
    r'payload|uuid|sid|sender|destination|source|address|station_id|name)"\s*:\s*)'
    r'("[^"]*"|\[[^\]]*\])',
    re.IGNORECASE,
)
_REDACT_FORM_RE = re.compile(
    r'(?<![A-Za-z0-9_])((?:pwd|passwd|password|pass)=)[^&\s]*', re.IGNORECASE
)
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(
    r"\[(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}\]"
    r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}"
    r"[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
_URL_HOST_RE = re.compile(
    r"(?P<scheme>https?://)(?P<host>\[[^\]]+\]|[^/:?\s]+)",
    re.IGNORECASE,
)
_PEM_RE = re.compile(
    r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.DOTALL
)
_SENSITIVE_TRACE_LABELS = ("cert/request", "connect", "acl-poll", "discovery")


def _redact_url_host(match: re.Match[str]) -> str:
    """Keep ABB portal hosts useful while hiding local gateway hostnames."""
    host = match.group("host").strip("[]").lower()
    if host == "abb.com" or host.endswith(".abb.com"):
        return match.group(0)
    return f"{match.group('scheme')}<redacted-host>"


def _redact_body(text: str) -> str:
    """Mask credentials and device identifiers in a body string."""
    if not text:
        return text
    text = _REDACT_JSON_RE.sub(r'\1"***"', text)
    text = _REDACT_FORM_RE.sub(r'\1***', text)
    text = _PEM_RE.sub("<redacted-pem>", text)
    text = _UUID_RE.sub("<redacted-uuid>", text)
    text = _IPV4_RE.sub("<redacted-ip>", text)
    text = _IPV6_RE.sub("<redacted-ip>", text)
    text = _URL_HOST_RE.sub(_redact_url_host, text)
    return text


def _redact_headers(headers: Any) -> dict[str, str]:
    """Return request/response headers without authentication material."""
    redacted: dict[str, str] = {}
    for key, value in dict(headers).items():
        if key.lower() in {
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
        }:
            redacted[key] = "***"
        else:
            redacted[key] = _redact_body(str(value))
    return redacted


def _trace_body(label: str, body: str) -> str:
    """Never expose certificate, discovery, connect, or ACL event bodies."""
    if any(label.startswith(prefix) for prefix in _SENSITIVE_TRACE_LABELS):
        return "<redacted-sensitive-payload>"
    return _truncate(_redact_body(body))


def _truncate(text: str, limit: int = _TRUNCATE_LIMIT) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"…(+{len(text) - limit} more bytes)"


def _http_trace(resp: requests.Response, label: str = "") -> None:
    """Emit a DEBUG-level full request/response trace for ``resp``.

    Cookies, authorization, identities, certificates, and event payloads are
    never emitted. Early-exits cheaply when DEBUG is off.
    """
    if not _LOGGER.isEnabledFor(logging.DEBUG):
        return
    req = resp.request
    tag = f"[{label}] " if label else ""

    body: Any = req.body
    if isinstance(body, bytes):
        try:
            body = body.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            body = repr(body)
    body_text = body or ""

    _log(logging.DEBUG, "%s>> %s %s", tag, req.method, _redact_body(req.url))
    _log(logging.DEBUG, "%s>> req headers: %s", tag, _redact_headers(req.headers))
    if body_text:
        _log(logging.DEBUG, "%s>> req body: %s",
             tag, _trace_body(label, str(body_text)))

    _log(logging.DEBUG, "%s<< HTTP %d %s (%d bytes)",
         tag, resp.status_code, resp.reason or "", len(resp.content))
    _log(logging.DEBUG, "%s<< resp headers: %s", tag, _redact_headers(resp.headers))
    try:
        resp_text = decode_gateway_text(resp.content)
    except Exception as err:  # noqa: BLE001
        resp_text = f"<undecodable: {err}>"
    _log(logging.DEBUG, "%s<< resp body: %s",
         tag, _trace_body(label, resp_text))


class PortalError(Exception):
    """Raised when a portal API call fails."""


def generate_keypair_and_csr(username: str) -> tuple[bytes, bytes, rsa.RSAPrivateKey]:
    """Generate an RSA-2048 keypair and a CSR with subject CN=username.

    Returns ``(private_key_pem, csr_pem, private_key_object)``.
    """
    _log(logging.INFO, "[step 1/8] Generating RSA-2048 keypair + CSR")
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, username)]))
        .sign(priv, hashes.SHA256())
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM)
    _log(logging.DEBUG, "Generated keypair (%d-byte priv) and CSR (%d-byte PEM)",
                  len(priv_pem), len(csr_pem))
    return priv_pem, csr_pem, priv


def resolve_portal_url(username: str) -> str:
    """Look up the regional portal URL via the GEO service."""
    sha = hashlib.sha256(username.encode()).hexdigest()
    _log(logging.INFO, "[step 2/8] GEO lookup (username hash redacted)")
    try:
        resp = requests.get(
            f"{GEO_URL}/api/config/services",
            params={"by_username_sha256": sha},
            timeout=10,
        )
        _http_trace(resp, "geo")
        _log(logging.DEBUG, "GEO -> HTTP %d (%d bytes)", resp.status_code, len(resp.content))
        resp.raise_for_status()
        api_hosts = resp.json().get("api") or []
        if api_hosts:
            url = f"https://{api_hosts[0]}"
            _log(logging.INFO, "Portal URL resolved: %s", url)
            return url
        _log(logging.WARNING, "GEO returned empty api host list; falling back to %s", DEFAULT_PORTAL_URL)
    except (requests.RequestException, ValueError) as err:
        _log(logging.WARNING, "GEO lookup failed (%s); falling back to %s", err, DEFAULT_PORTAL_URL)
    return DEFAULT_PORTAL_URL


def request_certificate(
    portal_url: str,
    username: str,
    password: str,
    csr_pem: bytes,
    client_name: str,
) -> bytes:
    """Submit the CSR to the portal and return the signed cert (PEM)."""
    csr_b64 = base64.b64encode(csr_pem).decode()
    url = f"{portal_url}/certificate/request"
    _log(logging.INFO, 
        "[step 3/8] POST %s (HTTP Digest auth, client-name=%s, client-type=%s)",
        url, client_name, CLIENT_TYPE,
    )
    resp = requests.post(
        url,
        auth=requests.auth.HTTPDigestAuth(username, password),
        json={
            "client-csr": csr_b64,
            "client-name": client_name,
            "client-type": CLIENT_TYPE,
        },
        timeout=DEFAULT_TIMEOUT,
    )
    _http_trace(resp, "cert/request")
    _log(logging.INFO, "Cert response: HTTP %d (%d bytes)", resp.status_code, len(resp.content))
    if resp.status_code == 401:
        raise PortalError("Portal authentication failed (HTTP 401) — check MyBuildings username/password")
    if resp.status_code not in (200, 201):
        _log(logging.ERROR, "Certificate request failed (body redacted)")
        raise PortalError(
            f"Certificate request failed: HTTP {resp.status_code}"
        )

    body = resp.text.strip()
    if body.startswith("-----BEGIN"):
        _log(logging.DEBUG, "Cert returned as raw PEM (%d bytes)", len(body))
        return body.encode()

    # Fallback for environments that JSON-wrap the cert.
    try:
        data = resp.json()
        cert_field = data.get("client-certificate") or data.get("certificate") or ""
        if cert_field.startswith("-----BEGIN"):
            return cert_field.encode()
        return base64.b64decode(cert_field)
    except (ValueError, KeyError) as err:
        raise PortalError(f"Could not parse certificate response: {err}") from err


def derive_identity(cert_pem: bytes, portal_username: str) -> dict[str, str]:
    """Derive SIP username, GRUU and own_portal_uuid from a signed cert."""
    _log(logging.INFO, "[step 4/8] Deriving identity from certificate")
    cert = x509.load_pem_x509_certificate(cert_pem)
    der = cert.public_bytes(serialization.Encoding.DER)
    sha1 = hashlib.sha1(der).hexdigest().upper()
    gruu = sha1[:5].lower()

    own_uuid = ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for uri in san.value.get_values_for_type(x509.UniformResourceIdentifier):
            if "/api/client/" in uri:
                own_uuid = uri.rsplit("/", 1)[-1]
                break
    except x509.ExtensionNotFound:
        pass
    if not own_uuid:
        raise PortalError("Could not extract own_portal_uuid from certificate SAN")

    sip_username = f"{portal_username}_{gruu}"
    _log(logging.INFO, "Identity derived successfully (values redacted)")
    return {
        "fingerprint_sha1": sha1,
        "gruu": gruu,
        "sip_username": sip_username,
        "own_portal_uuid": own_uuid,
    }


def compute_integrity_code(fingerprint_sha1: str, rand: int | None = None) -> tuple[str, str]:
    """Return (eight_char_code, display_code) where display = ``NNNN HHHH``.

    ``fingerprint_sha1`` must be the 40-char uppercase hex SHA-1 of the
    cert DER.  ``rand`` is any integer 0..9999 — picked at random when None.
    """
    if rand is None:
        rand = random.randint(0, 9999)
    if not 0 <= rand <= 9999:
        raise ValueError("rand must be in 0..9999")
    if len(fingerprint_sha1) != 40:
        raise ValueError("fingerprint must be 40 hex chars")

    decorated = ":".join(fingerprint_sha1[i : i + 2] for i in range(0, 40, 2))
    rand_str = f"{rand:04d}"
    hhhh = hashlib.md5(f"{rand_str}:{decorated}".encode()).hexdigest().upper()[:4]
    eight = f"{rand_str}{hhhh}"
    display = f"{rand_str} {hhhh}"
    _log(logging.INFO, "[step 5/8] Computed integrity code (value redacted)")
    return eight, display


def _mtls_session(cert_pem: bytes, key_pem: bytes) -> tuple[requests.Session, list[str]]:
    """Create a requests Session using client cert + key files for mTLS.

    Returns (session, list_of_temp_paths_to_clean_up).
    """
    cert_file = tempfile.NamedTemporaryFile(suffix=".pem", delete=False)
    cert_file.write(cert_pem)
    cert_file.close()
    key_file = tempfile.NamedTemporaryFile(suffix=".pem", delete=False)
    key_file.write(key_pem)
    key_file.close()
    session = requests.Session()
    session.cert = (cert_file.name, key_file.name)
    return session, [cert_file.name, key_file.name]


def _cleanup(paths: list[str]) -> None:
    for p in paths:
        try:
            Path(p).unlink(missing_ok=True)
        except OSError:
            pass


def list_pairable_devices(
    portal_url: str,
    cert_pem: bytes,
    key_pem: bytes,
    attempts: int = 5,
    interval: float = 2.0,
) -> dict[str, tuple[str, str]]:
    """Return ``{portal_uuid: (client_type, name)}`` of pairable devices.

    Reads the latest discovery event with the new client identity.  A brand
    new identity can see an empty event list for a few seconds, so an empty
    list is retried; an empty result after ``attempts`` tries is returned.
    """
    session, temps = _mtls_session(cert_pem, key_pem)
    try:
        for n in range(1, attempts + 1):
            try:
                resp = session.get(
                    f"{portal_url}/event",
                    params={
                        "type": EVENT_TYPE_DISCOVERY,
                        "pagination_limit": 1,
                        "pagination_page": 1,
                        "order": "desc",
                    },
                    timeout=DEFAULT_TIMEOUT,
                )
            except requests.RequestException as err:
                raise PortalError(f"Discovery request failed: {err}") from err
            _http_trace(resp, f"discovery[{n}]")
            if resp.status_code != 200:
                raise PortalError(f"Discovery request failed: HTTP {resp.status_code}")
            try:
                events = (resp.json() or {}).get("events") or []
            except ValueError as err:
                raise PortalError("Discovery response is not JSON") from err
            if events:
                return _pairable_entries(events[0].get("payload", ""))
            _log(logging.DEBUG, "Discovery attempt %d: no discovery yet", n)
            if n < attempts:
                time.sleep(interval)
        return {}
    finally:
        session.close()
        _cleanup(temps)


def _pairable_entries(payload_b64: str) -> dict[str, tuple[str, str]]:
    """Decode a discovery payload and keep the entries the app can pair."""
    pad = "=" * (-len(payload_b64) % 4)
    try:
        entries = _json.loads(base64.b64decode(payload_b64 + pad))
    except (ValueError, UnicodeDecodeError) as err:
        raise PortalError(f"Could not decode discovery payload: {err}") from err
    if not isinstance(entries, dict):
        raise PortalError("Discovery payload is not a JSON object")

    pairable_types = {t.lower() for t in PAIRABLE_CLIENT_TYPES}
    devices: dict[str, tuple[str, str]] = {}
    for uid, info in entries.items():
        if not isinstance(info, dict):
            continue
        client_type = str(info.get("type") or "").lower()
        name = repair_utf8_mojibake(str(info.get("name") or ""))
        # The official app hides entries whose name starts with "_no_app".
        if client_type in pairable_types and not name.startswith("_no_app"):
            devices[str(uid).lower()] = (client_type, name)
    _log(
        logging.INFO,
        "Discovery lists %d entries, %d pairable: %s",
        len(entries),
        len(devices),
        ", ".join(sorted(t for t, _ in devices.values())) or "none",
    )
    return devices


def send_connect_event(
    portal_url: str,
    cert_pem: bytes,
    key_pem: bytes,
    gateway_uuid: str,
    own_uuid: str,
    integrity_code: str,
) -> int:
    """POST a welcome.connect event so the gateway shows a pending request.

    Returns the accepted HTTP status (200 or 201).

    The integrity code is included for traceability/debug, but the gateway
    derives the expected code from our cert independently.
    """
    body = {
        "id": str(uuid.uuid4()),
        "type": EVENT_TYPE_CONNECT,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00"),
        "destination": [gateway_uuid],
        "source": own_uuid,
        "payload": integrity_code,
    }
    _log(
        logging.INFO,
        "[step 6/8] POST %s/event type=%s (identifiers redacted)",
        portal_url,
        EVENT_TYPE_CONNECT,
    )
    _log(logging.DEBUG, "Connect event metadata redacted")
    session, temps = _mtls_session(cert_pem, key_pem)
    try:
        try:
            resp = session.post(
                f"{portal_url}/event", json=body, timeout=DEFAULT_TIMEOUT
            )
        except requests.RequestException as err:
            raise PortalError(f"Connect event failed: {type(err).__name__}") from err
        _http_trace(resp, "connect")
        _log(logging.INFO, "Connect event response: HTTP %d", resp.status_code)
        if resp.status_code not in (200, 201):
            _log(logging.ERROR, "Connect event rejected (body redacted)")
            raise PortalError(
                f"Connect event rejected: HTTP {resp.status_code}"
            )
        return resp.status_code
    finally:
        session.close()
        _cleanup(temps)


class AclRevokedError(PortalError):
    """The device answered our pairing with an empty (revoking) ACL update."""


class ClientRejectedError(PortalError):
    """The portal refuses this client identity (removed or revoked)."""


# HTTP statuses that mean the portal will never accept this client identity.
_POLL_FATAL_STATUSES = frozenset({401, 403, 404})


def portal_timestamp(moment: datetime) -> str:
    """Format a ``newer_than`` value like the official app (UTC, +0000)."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+0000")


def _event_ids(*values: Any) -> list[str]:
    """Normalize event address fields (string or list) to lowercase IDs."""
    ids: list[str] = []
    for value in values:
        items = value if isinstance(value, list) else [value]
        ids.extend(str(item).strip().lower() for item in items if item)
    return ids


# Grants of the paired client that setup and diagnostics report.  The official
# app checks none of them on an incoming call, so a gateway that skips a client
# when ringing must do so from its own copy of these grants.
CLIENT_PERMISSION_KEYS = ("conversation", "surveillance")


def _paired_permission(
    config: configparser.ConfigParser, sip_username: str, key: str
) -> str:
    if not sip_username or config.defaults():
        return "unknown"
    grants = []
    for section in config.sections():
        if section.startswith("user_"):
            user = config[section]
            if user.get("username", user.get("user")) == sip_username:
                grants.append(user.get(key))
    if len(grants) == 1 and grants[0] in ("yes", "no"):
        return grants[0]
    return "unknown"


def _relay_address_from_acl(raw_address: str) -> str | None:
    """Return the numeric relay address from an ACL ``address`` value, or None."""
    value = raw_address.strip().strip("<>")
    if not value:
        return None
    value = value.split("@", 1)[0].split(";", 1)[0].strip()
    if value.lower().startswith(("sip:", "sips:")):
        value = value.split(":", 1)[1].strip()
    return value if value.isascii() and value.isdigit() else None


def _extract_acl_relays(
    config: configparser.ConfigParser, *, log_skipped: bool = False
) -> list[dict[str, str]]:
    """Return relay actuators from ``[relay_*]`` sections of an ACL INI."""
    relays: list[dict[str, str]] = []
    seen_addresses: set[str] = set()
    for sec in config.sections():
        if not sec.startswith("relay_"):
            continue
        raw_address = config.get(sec, "address", fallback="").strip()
        if not raw_address:
            continue
        address = _relay_address_from_acl(raw_address)
        if address is None:
            if log_skipped:
                _log(
                    logging.WARNING,
                    "Skipping ACL relay section with unsupported address format",
                )
            continue
        if address in seen_addresses:
            continue
        seen_addresses.add(address)
        raw_name = config.get(sec, "name", fallback="").strip()
        name = repair_utf8_mojibake(raw_name) or f"Relay {address}"
        relays.append({"name": name, "address": address})
    return relays


def _pairing_metadata(payload: str, sip_username: str) -> dict[str, Any]:
    # Only the INI after the encrypted SIP password describes capabilities.
    try:
        raw = base64.b64decode(payload + "=" * (-len(payload) % 4), validate=True)
        _, separator, ini = raw.partition(b"\n")
        config = configparser.ConfigParser(interpolation=None)
        config.read_string(decode_gateway_text(ini.rstrip(b"\x00")))
    except (ValueError, configparser.Error):
        return {"status": "invalid_record"}
    if not separator or not config.has_section("network") or config.defaults():
        return {"status": "invalid_record"}

    family = config.get("network", "systemtype", fallback="")
    return {
        "status": "found",
        "system_type": family
        if family in ("GlobalIP", "mrange", "allegro")
        else "unknown",
        "open_door_permission": _paired_permission(config, sip_username, "opendoor"),
        "conversation_permission": _paired_permission(
            config, sip_username, "conversation"
        ),
        "relay_count": len(_extract_acl_relays(config)),
        "second_lock_doors": sum(
            1
            for sec in config.sections()
            if sec.startswith("outdoorstation_")
            and config.get(sec, "secondunlock", fallback="").strip() == "1"
        ),
    }


def read_pairing_diagnostics(
    portal_url: str,
    cert_pem: bytes,
    key_pem: bytes,
    own_uuid: str,
    panel_uuid: str,
    sip_username: str,
) -> dict[str, Any]:
    """Read the most recent retained ACL addressed to this client by its panel."""
    if not all((cert_pem, key_pem, own_uuid, panel_uuid, sip_username)):
        return {"status": "missing_pairing_identity"}
    session, temps = _mtls_session(cert_pem, key_pem)
    try:
        response = session.get(
            f"{portal_url.rstrip('/')}/event",
            params={
                "type": EVENT_TYPE_ACL_UPDATE,
                "portal_client": panel_uuid,
                "order": "desc",
                "pagination_limit": 20,
                "pagination_page": 1,
            },
            timeout=15,
        )
        if response.status_code != 200:
            return {"status": "portal_unavailable"}
        body = response.json()
    except (requests.RequestException, ValueError):
        return {"status": "portal_unavailable"}
    finally:
        session.close()
        _cleanup(temps)

    events = body.get("events") if isinstance(body, dict) else None
    if not isinstance(events, list):
        return {"status": "portal_unavailable"}
    for event in events:
        if not isinstance(event, dict) or event.get("type") != EVENT_TYPE_ACL_UPDATE:
            continue
        if panel_uuid.lower() not in _event_ids(
            event.get("sender"), event.get("source")
        ):
            continue
        if own_uuid.lower() not in _event_ids(
            event.get("destination"), event.get("destinations")
        ):
            continue
        payload = event.get("payload")
        if payload == "":
            return {"status": "revoked"}
        if not isinstance(payload, str):
            return {"status": "invalid_record"}
        return _pairing_metadata(payload, sip_username)
    return {"status": "not_found"}


def poll_acl_update(
    portal_url: str,
    cert_pem: bytes,
    key_pem: bytes,
    own_uuid: str,
    attempts: int = 30,
    interval: float = 3.0,
    on_attempt: Callable[[int], None] | None = None,
    target_uuid: str = "",
    newer_than: str = "",
) -> str | None:
    """Poll until an ACL-update addressed to ``own_uuid`` arrives.

    ``on_attempt`` receives each 1-based attempt number before it runs.
    With ``target_uuid`` and ``newer_than`` (app-managed devices), every
    second attempt uses the official app's Wi-Fi panel query, which filters
    on the sending device and on time; there, an event from ``target_uuid``
    without any destination is accepted, as the official app does.
    Returns the base64-decoded payload as text, or None on timeout.
    Raises ClientRejectedError when the portal rejects this client,
    AclRevokedError when the device answers with an empty ACL update, and
    PortalError for a response that is not an event list.
    """
    own = own_uuid.lower()
    target = target_uuid.lower()
    queries: list[tuple[str, dict[str, Any] | str]] = [
        (
            "inbox",
            {
                "type": EVENT_TYPE_ACL_UPDATE,
                "order": "desc",
                "pagination_limit": 5,
                "pagination_page": 1,
            },
        )
    ]
    if target and newer_than:
        # Passed as a raw string so "+0000" goes out unencoded, byte for
        # byte what the official app sends.
        queries.append(
            (
                "device",
                f"type={EVENT_TYPE_ACL_UPDATE}&portal_client={target}"
                f"&newer_than={newer_than}",
            )
        )
    _log(
        logging.INFO,
        "[step 8/8] Polling /event?type=%s (client id redacted; max %d "
        "attempts, %.1fs interval, %d query variant(s))",
        EVENT_TYPE_ACL_UPDATE,
        attempts,
        interval,
        len(queries),
    )
    traced: set[str] = set()
    session, temps = _mtls_session(cert_pem, key_pem)
    try:
        for n in range(1, attempts + 1):
            if on_attempt is not None:
                on_attempt(n)
            variant, params = queries[(n - 1) % len(queries)]
            try:
                resp = session.get(
                    f"{portal_url}/event", params=params, timeout=DEFAULT_TIMEOUT
                )
            except requests.RequestException as err:
                _log(logging.DEBUG, "Poll attempt %d (%s): transport error %s",
                     n, variant, type(err).__name__)
                time.sleep(interval)
                continue
            if variant not in traced:
                traced.add(variant)
                _http_trace(resp, f"acl-poll[{n}]")
            if resp.status_code in _POLL_FATAL_STATUSES:
                raise ClientRejectedError(
                    f"ACL poll rejected by the portal: HTTP {resp.status_code}"
                )
            if resp.status_code != 200:
                _log(logging.DEBUG, "Poll attempt %d (%s): HTTP %d, retrying",
                     n, variant, resp.status_code)
                time.sleep(interval)
                continue
            try:
                body = resp.json()
            except ValueError as err:
                raise PortalError("ACL poll response is not JSON") from err
            events = body.get("events") if isinstance(body, dict) else None
            if events is None:
                events = []
            if not isinstance(events, list):
                raise PortalError("ACL poll response has no event list")
            _log(
                logging.DEBUG,
                "Poll attempt %d (%s): HTTP 200, %d bytes, keys=%s, %d events",
                n,
                variant,
                len(resp.content),
                ",".join(sorted(body)) if isinstance(body, dict) else "-",
                len(events),
            )
            # The official app reads the device query's newest event from
            # the end of the list; the inbox query is ordered newest first.
            if variant == "device":
                events = list(reversed(events))
            for index, evt in enumerate(events):
                if not isinstance(evt, dict):
                    continue
                destinations = _event_ids(
                    evt.get("destination"), evt.get("destinations")
                )
                senders = _event_ids(evt.get("sender"), evt.get("source"))
                for_us = own in destinations
                from_target = bool(target) and target in senders
                has_content = bool(evt.get("payload"))
                _log(
                    logging.DEBUG,
                    "Poll attempt %d item %d: for us=%s, from target=%s, "
                    "other recipients=%s, has content=%s",
                    n,
                    index,
                    for_us,
                    from_target,
                    bool(destinations) and not for_us,
                    has_content,
                )
                # Only the time-filtered device query may accept an event by
                # sender alone; the inbox query also returns older events.
                if not (
                    for_us
                    or (variant == "device" and from_target and not destinations)
                ):
                    continue
                if not has_content:
                    if for_us:
                        raise AclRevokedError(
                            "The device answered with an empty ACL update"
                        )
                    continue
                payload_b64 = str(evt["payload"])
                pad = "=" * (-len(payload_b64) % 4)
                raw = base64.b64decode(payload_b64 + pad)
                _log(logging.INFO,
                    "ACL-update arrived (%d-byte payload) on attempt %d (%s)",
                    len(raw), n, variant,
                )
                return decode_gateway_text(raw)
            time.sleep(interval)
        _log(logging.WARNING, "ACL-update polling timed out after %d attempts", attempts)
        return None
    finally:
        session.close()
        _cleanup(temps)


def _parse_acl_config(payload: str) -> configparser.ConfigParser | None:
    """Parse the INI body after the encrypted SIP password, or return None."""
    lines = payload.splitlines()
    if len(lines) < 2:
        return None
    config = configparser.ConfigParser(interpolation=None)
    try:
        config.read_string("\n".join(lines[1:]).replace("\x00", ""))
    except configparser.Error:
        return None
    return config


def acl_system_type(payload: str) -> str:
    """Return the ``[network] systemtype`` of an ACL-update payload, or ""."""
    config = _parse_acl_config(payload)
    if config is None:
        return ""
    return config.get("network", "systemtype", fallback="").strip()


def acl_local_id(payload: str) -> str:
    """Return the ``[network] localid`` of an ACL-update payload, or ""."""
    config = _parse_acl_config(payload)
    if config is None:
        return ""
    return config.get("network", "localid", fallback="").strip()


def acl_client_permissions(payload: str, sip_username: str) -> dict[str, str]:
    """Return ``yes``/``no``/``unknown`` for each of ``CLIENT_PERMISSION_KEYS``.

    ``unknown`` means the ACL has no single ``[user_N]`` section for
    ``sip_username`` with a yes/no value for that key.
    """
    config = _parse_acl_config(payload)
    if config is None:
        return {key: "unknown" for key in CLIENT_PERMISSION_KEYS}
    return {
        key: _paired_permission(config, sip_username, key)
        for key in CLIENT_PERMISSION_KEYS
    }


def acl_relays(payload: str) -> list[dict[str, str]]:
    """Return relay actuators from ``[relay_*]`` sections of an ACL payload."""
    config = _parse_acl_config(payload)
    if config is None:
        return []
    relays = _extract_acl_relays(config, log_skipped=True)
    if relays:
        _log(logging.INFO, "ACL-update parsed: %d relay(s)", len(relays))
    return relays


def parse_acl_update(
    payload: str, private_key_pem: bytes, app_sip_username: str | None = None
) -> tuple[str, str, list[dict[str, Any]]]:
    """Decode an ACL-update payload.

    Returns ``(sip_password, sip_domain, doors)`` where each door includes
    ``name``, ``address``, ``station_id``, and optional station metadata.
    ``doors`` may be empty: an app-managed Wi-Fi indoor station without an IP
    gateway lists no outdoor stations in its ACL.  If
    the ACL provides ``[network] localid``, it is copied to every door as
    ``local_id`` because the official app uses it as the SIP target's display
    name.
    """
    _log(logging.INFO, "Parsing ACL-update payload (%d bytes)", len(payload))
    lines = payload.splitlines()
    if not lines:
        raise PortalError("Empty ACL-update payload")

    encrypted_b64 = lines[0].strip()
    # The gateway pads the payload with NUL bytes — strip them before parsing.
    rest = "\n".join(lines[1:]).replace("\x00", "").rstrip()

    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    try:
        sip_password = priv.decrypt(
            base64.b64decode(encrypted_b64), padding.PKCS1v15()
        ).decode().strip()
    except Exception as err:  # noqa: BLE001
        raise PortalError(f"SIP password decryption failed: {err}") from err
    _log(logging.INFO, "SIP password decrypted (%d chars; value redacted)", len(sip_password))

    # ACL values are literal text; a "%" in a door name must not be treated
    # as interpolation syntax.
    config = configparser.ConfigParser(interpolation=None)
    try:
        config.read_string(rest)
    except configparser.Error as err:
        raise PortalError(f"Could not parse ACL-update INI body: {err}") from err

    sip_domain = (
        config.get("network", "domain", fallback="")
        if config.has_section("network")
        else ""
    )
    local_id = (
        config.get("network", "localid", fallback="").strip()
        if config.has_section("network")
        else ""
    )

    restrict_unlock = (
        app_sip_username is not None
        and config.get("network", "systemtype", fallback="") == "GlobalIP"
        and _paired_permission(config, app_sip_username, "opendoor") != "yes"
    )
    doors: list[dict[str, Any]] = []
    station_ids: set[str] = set()
    for sec in config.sections():
        if not sec.startswith("outdoorstation_"):
            continue
        # Only the absence of outdoor station sections enables ring learning.
        # An incomplete section must not change the panel's pairing mode.
        address = config.get(sec, "address", fallback="").strip()
        match = re.fullmatch(r"sips?:([^@;<>\s]+)@[^@;<>\s]+(?:;[^<>\s]+)?", address, re.I)
        if not match:
            raise PortalError("Invalid outdoor station address in ACL update")
        station_id = match.group(1)
        if station_id in station_ids:
            raise PortalError("Duplicate outdoor station ID in ACL update")
        station_ids.add(station_id)
        station_type = config.get(sec, "type", fallback="").strip()
        door: dict[str, Any] = {
            "name": repair_utf8_mojibake(config.get(sec, "name", fallback=sec)),
            "address": address,
            "station_id": station_id,
        }
        if local_id:
            door["local_id"] = local_id
        if station_type:
            door["type"] = station_type
        if restrict_unlock or (station_type and station_type != "1"):
            door["can_unlock"] = False
        if config.has_option(sec, "secondunlock"):
            second_unlock = config.get(sec, "secondunlock").strip()
            if second_unlock not in ("0", "1"):
                raise PortalError("Invalid second-lock capability in ACL update")
            door["second_lock"] = second_unlock == "1"
        doors.append(door)

    _log(
        logging.INFO,
        "ACL-update parsed: SIP domain redacted, %d door(s)",
        len(doors),
    )
    for d in doors:
        _log(logging.DEBUG, "  door metadata redacted")

    # M2240x Wi-Fi indoor stations without an IP gateway publish no
    # [outdoorstation_*] sections; their doors are learned from the first
    # ring of each station instead.
    if not sip_domain:
        raise PortalError("ACL-update payload missing network domain")
    return sip_password, sip_domain, doors


def default_client_name() -> str:
    """Return the friendly device label registered with the portal."""
    return f"ha-{int(time.time())}"


# ---------------------------------------------------------------------------
# Gateway-side automated approval (uses the gateway's local web admin CGI).
# ---------------------------------------------------------------------------

DEFAULT_GATEWAY_PERMISSIONS: dict[str, str] = {
    "conversation": "yes",
    "surveillance": "yes",
    "opendoor": "yes",
    "switchlight": "yes",
    "accesshistory": "yes",
    "deletehistory": "yes",
    "updatenotify": "yes",
}


class GatewayAdminError(Exception):
    """Raised when a call to the gateway's local admin CGI fails."""


class GatewayWebAdminMissingError(GatewayAdminError):
    """The device answers HTTPS but has no 83342-style web admin login."""


# Body-encoding variants tried by ``_gw_post`` in order.  The first one is
# what rankjie's gateway accepts (verified live) and what we observe in
# Chrome dev-tools captures: ``application/x-www-form-urlencoded`` Content-Type
# with a literal JSON string body.  Other firmware revisions appear to be
# stricter — falling back to real ``op=...&...`` form encoding or to a true
# ``application/json`` request body keeps the integration working without
# requiring users to capture cURLs.
_GW_BODY_VARIANTS: tuple[tuple[str, str], ...] = (
    ("application/x-www-form-urlencoded", "json-literal"),
    ("application/x-www-form-urlencoded", "form"),
    ("application/json", "json"),
)


def _encode_gw_body(body: dict, variant: str) -> str:
    if variant == "form":
        return urllib.parse.urlencode(body)
    # "json-literal" and "json" both serialise as a JSON string; only the
    # Content-Type header changes between them.
    return _json.dumps(body)


def _gw_post(
    session: requests.Session,
    gateway_ip: str,
    path: str,
    body: dict,
    timeout: float = 15,
) -> dict:
    """POST a body to a gateway CGI endpoint with automatic encoding fallback.

    Tries body shapes in this order until one returns a non-empty JSON object:

      1. ``Content-Type: application/x-www-form-urlencoded`` + JSON-literal
         body (the shape we observe in Chrome dev-tools captures and the only
         shape that works on rankjie's gateway).
      2. Same Content-Type + actual ``op=...&key=value`` form encoding.
      3. ``Content-Type: application/json`` + JSON body.

    HTTP/transport errors and non-200 responses raise ``GatewayAdminError``
    immediately (no fallback — that's a real failure, not a content-type
    mismatch).  Self-signed gateway certs mean verification stays disabled.
    """
    last_status = 0
    last_text = ""
    last_parsed: dict = {}
    op_label = body.get("op", "?")

    for content_type, variant in _GW_BODY_VARIANTS:
        headers = {
            "Content-Type": content_type,
            "Origin": f"https://{gateway_ip}",
            "Referer": f"https://{gateway_ip}/config.html?v=0.1",
        }
        data = _encode_gw_body(body, variant)
        resp = session.post(
            f"https://{gateway_ip}{path}",
            data=data,
            headers=headers,
            timeout=timeout,
            verify=False,
        )
        _http_trace(resp, f"gw{path}?op={op_label}[{variant}]")
        if resp.status_code != 200:
            raise GatewayAdminError(
                f"{path} returned HTTP {resp.status_code} (body redacted)"
            )

        text = decode_gateway_text(resp.content).strip()
        if not text:
            parsed: dict = {}
        else:
            try:
                parsed = _json.loads(text)
            except ValueError:
                # Some endpoints return a bare scalar like "1" or "FALSE".
                parsed = {"_raw": text}

        last_status, last_text, last_parsed = resp.status_code, text, parsed

        if parsed:
            if variant != "json-literal":
                _log(logging.WARNING,
                    "Gateway %s op=%s succeeded with fallback body encoding %r "
                    "(default 'json-literal' returned empty). Your gateway "
                    "firmware appears stricter than the reference build — "
                    "future calls will retry from the default each time.",
                    path, op_label, variant,
                )
            return parsed

        _log(logging.DEBUG,
            "Gateway %s op=%s returned empty body with encoding %r; trying next variant",
            path, op_label, variant,
        )

    _log(logging.WARNING,
        "Gateway %s op=%s returned empty body with all encodings tried "
        "(last HTTP %d, body=%r). The gateway answers empty when the Referer "
        "does not match the origin of its most recent web admin login, for "
        "example after a browser login between ours and this call.",
        path, op_label, last_status, last_text,
    )
    return last_parsed


def _gateway_login(
    gateway_ip: str, admin_username: str, admin_password: str
) -> requests.Session:
    """Authenticate to the gateway web admin and return the live session."""
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    _log(logging.INFO,
        "Logging into gateway https://%s/cgi-bin/checklogin.cgi as %s",
        gateway_ip, admin_username,
    )
    session = requests.Session()
    resp = session.post(
        f"https://{gateway_ip}/cgi-bin/checklogin.cgi",
        data=_json.dumps(
            {
                "username": admin_username,
                "password": urllib.parse.quote(admin_password, safe=""),
            }
        ),
        # The gateway keeps the origin of the last login's Referer and answers
        # later CGI calls whose Referer lacks "<origin>config.html" with -8 or
        # an empty body. Without a Referer the login keeps whatever origin the
        # last browser login left, http:// or https://, IP or hostname.
        headers={
            "Content-Type": "application/json",
            "Referer": f"https://{gateway_ip}/index.html",
        },
        timeout=15,
        verify=False,
    )
    _http_trace(resp, "checklogin")
    body = decode_gateway_text(resp.content).strip()
    _log(logging.DEBUG, "Gateway login response: HTTP %d (body redacted)", resp.status_code)
    if resp.status_code == 404:
        session.close()
        raise GatewayWebAdminMissingError(
            "Gateway web admin login endpoint not found (HTTP 404)"
        )
    if resp.status_code != 200 or body not in ("1", "2"):
        session.close()
        raise GatewayAdminError(
            f"Gateway login failed (HTTP {resp.status_code}; body redacted)"
        )
    cookie_names = list(session.cookies.keys())
    _log(logging.INFO,
        "Gateway login OK (server returned %r); session cookies: %s",
        body, cookie_names or "(none)",
    )
    if not cookie_names:
        _log(logging.WARNING,
            "checklogin.cgi returned %r but did NOT set any session cookies. "
            "Subsequent CGI calls will be unauthenticated and will likely "
            "return empty bodies. Enable DEBUG logging on "
            "custom_components.abb_welcome.portal to inspect the Set-Cookie "
            "response header and request shape.",
            body,
        )
    return session


def gateway_local_info(
    gateway_ip: str,
    admin_password: str,
    *,
    admin_username: str = "admin",
) -> dict[str, Any]:
    """Return ``{"uuid", "portalname", "regstate", "constate"}`` from the gateway.

    This sidesteps the cloud discovery race — useful for new clients that
    aren't yet visible in any portal discovery event.
    """
    _log(logging.INFO, "Fetching gateway info via op=6 (uuid + portalname + regstate)")
    session = _gateway_login(gateway_ip, admin_username, admin_password)
    try:
        info = _gw_post(session, gateway_ip, "/cgi-bin/portalclient.cgi", {"op": "6"})
        _log(logging.INFO, "Gateway op=6 returned gateway metadata (values redacted)")
        if isinstance(info.get("portalname"), str):
            info = {**info, "portalname": repair_utf8_mojibake(info["portalname"])}
        if not info.get("uuid"):
            raise GatewayAdminError(
                "Gateway op=6 response missing uuid "
                f"(response keys: {sorted(info)}; values redacted)"
            )
        return info
    finally:
        session.close()


def gateway_authorize(
    gateway_ip: str,
    admin_password: str,
    client_name: str,
    integrity_code: str,
    *,
    admin_username: str = "admin",
    permissions: dict[str, str] | None = None,
    request_pause: float = 0.5,
) -> str:
    """Approve our pending pairing request on the gateway automatically.

    Returns the ``sid`` (e.g. ``"user_6"``) that was paired.

    Raises ``GatewayAdminError`` on any step failure.
    """
    perms = dict(DEFAULT_GATEWAY_PERMISSIONS)
    if permissions:
        perms.update(permissions)

    _log(logging.INFO, "[step 7/8] Auto-approving pairing (client name redacted)")
    session = _gateway_login(gateway_ip, admin_username, admin_password)
    try:
        time.sleep(request_pause)

        # 2. Find our pending sid by friendlyname.
        _log(logging.INFO, "Listing apps via op=10 to find pending entry")
        listing = _gw_post(session, gateway_ip, "/cgi-bin/portalclient.cgi", {"op": "10"})
        apps = listing.get("apps") or []
        _log(logging.DEBUG, "Gateway lists %d apps", len(apps))
        sid = ""
        for app in apps:
            if app.get("friendlyname") == client_name and app.get("state") == "unpaired":
                sid = app.get("sid", "")
                break
        if not sid:
            raise GatewayAdminError(
                f"No pending app named {client_name!r} on the gateway "
                "(connect event may not have arrived yet — try again)"
            )
        _log(logging.INFO, "Found pending app (identifiers redacted)")
        time.sleep(request_pause)

        # 3. Save permissions for the pending entry (op=2).
        perms_body = {"op": "2", "sid": sid, "state": "unpaired", **perms}
        _log(logging.INFO, "Setting permissions for pending app (identifiers redacted)")
        perms_result = _gw_post(
            session, gateway_ip, "/cgi-bin/portalclient.cgi", perms_body
        )
        _log(logging.DEBUG, "op=2 returned a response (body redacted)")
        if perms_result.get("result") != 1:
            raise GatewayAdminError(
                "Setting permissions failed (gateway body redacted)"
            )
        time.sleep(request_pause)

        # 4. Submit the integrity code (op=3).
        _log(logging.INFO, "Submitting integrity code for pending app")
        code_body = {"op": "3", "sid": sid, "securitycode": integrity_code}
        code_result = _gw_post(
            session, gateway_ip, "/cgi-bin/portalclient.cgi", code_body
        )
        _log(logging.DEBUG, "op=3 returned a response (body redacted)")
        if code_result.get("result") != 1:
            raise GatewayAdminError(
                "Integrity code rejected (gateway body redacted)"
            )
        _log(logging.INFO, "Gateway accepted integrity code; app is paired")
        return sid
    finally:
        session.close()
