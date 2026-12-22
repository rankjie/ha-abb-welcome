"""Persistent SIP listener for incoming intercom INVITEs.

Maintains a long-lived REGISTER on the gateway so the integration receives
``INVITE`` messages within tens of milliseconds of someone pressing the
doorbell — much faster than the 30 s cloud-event poll.

The listener runs on its own asyncio task on a dedicated socket and uses a
distinct ``Contact`` URI from :mod:`sip_client`, so unlock requests and
incoming-call notifications coexist as independent SIP bindings on the
gateway.

By default it observes incoming calls without accepting them.  When a
camera consumer opens the stream while a matching INVITE is pending, the
media pipeline can ask this listener for early media with ``183 Session
Progress``. Pickup sends ``200 OK`` on the same dialog, avoiding a second
call to a station that is already ringing.
``CANCEL`` from the gateway (someone else picked up, or timeout) is
acknowledged properly with ``200 OK`` + ``487 Request Terminated`` so
the dialog closes without leaking transactions.
"""

from __future__ import annotations

import asyncio
import base64
import re
import ssl
import time
import uuid
import warnings
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .const import RING_VIDEO_SIZE_FIRST
from .intercom_dialer import (
    MediaDescription,
    MediaEncryptionKeys,
    ParsedSdp,
    generate_media_encryption_keys,
    parse_sdp,
)
from .message_diagnostics import MAX_MESSAGE_DIAGNOSTICS_SECONDS, redact_message_body

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant
from .redaction import get_redacting_logger, sdp_for_log
from .sip_transaction import dialog_request, digest_authorization, parse_sip_head, read_sip_head

_LOGGER = get_redacting_logger(__name__)

# Refresh one minute before the requested binding lifetime ends.
DEFAULT_EXPIRES = 600
REFRESH_MARGIN = 60

# RFC 3261 Timer F: how long a REGISTER may wait for its final response.  A
# gateway that stops answering would otherwise leave the binding silently
# expired until the connection itself fails.
REGISTER_RESPONSE_TIMEOUT = 32

# Reconnect backoff steps (seconds) used after unexpected disconnects.
RECONNECT_BACKOFF = (2, 5, 10, 30, 60)
# How long an unanswered INVITE counts as a ring; its CANCEL ends it sooner.
_RING_WINDOW_SECONDS = 45

USER_AGENT = "ABB-Welcome-HA-Listener/1.0"


class RegisterRejectedError(RuntimeError):
    """The gateway answered REGISTER with a final status other than 200."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"REGISTER rejected with status {status_code}")
        self.status_code = status_code


class RegisterTimeoutError(RuntimeError):
    """The gateway sent no final response to REGISTER in time."""


def _listener_error_label(err: BaseException) -> tuple[str, int]:
    """Return a fixed label and numeric code that survive log redaction.

    The redaction filter blanks every text argument of a SIP log line, so the
    exception text itself cannot be logged.
    """
    if isinstance(err, RegisterRejectedError):
        return "register_rejected", err.status_code
    if isinstance(err, RegisterTimeoutError):
        return "register_timeout", 0
    if isinstance(err, asyncio.IncompleteReadError):
        return "connection_closed", len(err.partial)
    if isinstance(err, asyncio.LimitOverrunError):
        return "frame_too_large", err.consumed
    if isinstance(err, ssl.SSLError):
        return "tls_error", err.errno or 0
    if isinstance(err, ConnectionRefusedError):
        return "connection_refused", err.errno or 0
    if isinstance(err, ConnectionResetError):
        return "connection_reset", err.errno or 0
    if isinstance(err, TimeoutError):
        return "connect_timeout", 0
    if isinstance(err, OSError):
        return "os_error", err.errno or 0
    return "unexpected", 0


@dataclass
class IncomingCall:
    """Snapshot of an incoming INVITE."""

    caller_uri: str
    caller_user: str  # extracted user portion of the URI (often the station id)
    call_id: str
    from_header: str
    to_header: str
    via_header: str
    cseq: str
    raw_invite: bytes
    received_at: float


@dataclass
class AcceptedIncomingCall:
    """A door-station originated INVITE that HA has answered."""

    caller_uri: str
    caller_user: str
    call_id: str
    local_tag: str
    remote_tag: str
    invite_cseq: int
    remote_contact: str
    local_contact: str
    from_header: str
    to_header: str
    remote_sdp: ParsedSdp
    audio_local_port: int
    video_local_port: int
    local_send_keys: MediaEncryptionKeys | None = field(default=None, repr=False)
    ack_received: bool = False
    # False while the call is only previewed: early media flows, but the
    # door station still rings everywhere and nobody has picked up.
    answered: bool = True


@dataclass
class _AcceptedDialog:
    call: AcceptedIncomingCall
    invite: "_SipFrame"
    answer_headers: list[str]
    answer_body: str
    ack_received: bool = False
    ack_event: asyncio.Event = field(default_factory=asyncio.Event)
    ended_event: asyncio.Event = field(default_factory=asyncio.Event)
    end_reason: str = ""


RingCallback = Callable[[IncomingCall], Awaitable[None] | None]
FrameCallback = Callable[[dict[str, Any]], None]
MessageCallback = Callable[["_SipFrame"], None]

_KNOWN_SIP_METHODS = frozenset(
    {
        "ACK",
        "BYE",
        "CANCEL",
        "INFO",
        "INVITE",
        "MESSAGE",
        "NOTIFY",
        "OPTIONS",
        "PRACK",
        "PUBLISH",
        "REFER",
        "REGISTER",
        "SUBSCRIBE",
        "UPDATE",
    }
)
_KNOWN_CONTENT_TYPES = frozenset(
    {
        "application/dtmf-relay",
        "application/pidf+xml",
        "application/sdp",
        "application/simple-message-summary",
        "message/sipfrag",
        "text/plain",
    }
)


def _safe_method(value: str) -> str:
    """Return a fixed SIP method label, never an attacker-controlled token."""
    method = value.strip().upper()
    return method if method in _KNOWN_SIP_METHODS else "UNKNOWN"


def _safe_content_type(headers: list[tuple[str, str]]) -> str | None:
    """Return a known media type without user-controlled parameters."""
    value = _header(headers, "Content-Type")
    if not value:
        return None
    media_type = value.partition(";")[0].strip().lower()
    return media_type if media_type in _KNOWN_CONTENT_TYPES else "other"


def _summarise_frame(frame: "_SipFrame") -> dict[str, Any]:
    """Return privacy-safe protocol metadata for an HA event payload.

    Raw frames can contain private installation data and credentials. The
    regular frame event carries byte counts and fixed protocol labels only;
    optional sanitized MESSAGE diagnostics use a separate event.
    """
    summary: dict[str, Any] = {
        "is_response": frame.is_response,
        "protocol": "SIP/2.0",
        "header_count": len(frame.headers),
        "via_count": len(_all_headers(frame.headers, "Via")),
        "body_bytes": len(frame.body),
        "raw_bytes": len(frame.raw),
    }
    if frame.is_response:
        status_code = frame.status_code
        summary["status_code"] = status_code
        summary["start_line"] = (
            f"SIP/2.0 {status_code}" if status_code is not None else "SIP/2.0"
        )
    else:
        method = _safe_method(frame.method)
        summary["method"] = method
        summary["start_line"] = f"{method} <redacted> SIP/2.0"

    content_type = _safe_content_type(frame.headers)
    if content_type is not None:
        summary["content_type"] = content_type

    cseq = _header(frame.headers, "CSeq").split()
    if len(cseq) >= 2:
        summary["cseq_method"] = _safe_method(cseq[-1])
    return summary


# ---------------------------------------------------------------------------
# Low-level SIP helpers (async-friendly).
# ---------------------------------------------------------------------------


def _build_ssl_context() -> ssl.SSLContext:
    """SSL context that tolerates the gateway's old TLS / self-signed cert."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if hasattr(ssl, "TLSVersion"):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", category=DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
    try:
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
        context.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return context


def _header(headers: list[tuple[str, str]], name: str) -> str:
    wanted = name.lower()
    for key, value in headers:
        if key.lower() == wanted:
            return value
    return ""


def _all_headers(headers: list[tuple[str, str]], name: str) -> list[str]:
    wanted = name.lower()
    return [v for k, v in headers if k.lower() == wanted]


def _user_from_uri(uri: str) -> str:
    """Extract the 'user' portion of a SIP URI inside <...> or bare."""
    match = re.search(r"sips?:([^@>;\s]+)@", uri, re.IGNORECASE)
    if match:
        return match.group(1)
    return ""


def _tag_from_header(value: str) -> str:
    match = re.search(r"(?:^|[;\s])tag=([^;>\s]+)", value)
    return match.group(1) if match else ""


def _contact_uri(value: str) -> str:
    match = re.search(r"<([^>]+)>", value)
    if match:
        return match.group(1)
    return value.strip()


def _cseq_number(value: str) -> int:
    try:
        return int(value.split()[0])
    except (IndexError, ValueError):
        return 1


def _preferred_payload(
    desc: MediaDescription,
    preferred: tuple[str, ...],
) -> tuple[int, str, str | None, str, bool] | None:
    for codec in preferred:
        for pt in desc.payload_types:
            rtpmap = desc.rtpmap.get(pt, "")
            if codec.lower() in rtpmap.lower():
                return (
                    pt,
                    rtpmap,
                    desc.fmtp.get(pt),
                    desc.proto or "RTP/AVP",
                    desc.rtcp_mux,
                )
    if desc.payload_types:
        pt = desc.payload_types[0]
        return (
            pt,
            desc.rtpmap.get(pt, ""),
            desc.fmtp.get(pt),
            desc.proto or "RTP/AVP",
            desc.rtcp_mux,
        )
    return None


def _offered_video_size(desc: MediaDescription) -> str | None:
    """Return a video line's ``max-width`` x ``max-height`` as ``WxH``."""
    payload = _preferred_payload(desc, ("H264/90000",))
    params: dict[str, str] = {}
    for part in ((payload[2] if payload else None) or "").split(";"):
        key, _, value = part.partition("=")
        params[key.strip()] = value.strip()
    width, height = params.get("max-width"), params.get("max-height")
    return f"{width}x{height}" if width and height else None


def _can_accept_media(desc: MediaDescription) -> bool:
    if not desc.has_media_destination:
        return False
    if desc.media == "audio":
        return desc.pcma_payload_type is not None
    return desc.media == "video" and bool(desc.payload_types)


def _answer_medias(
    offer: ParsedSdp, video_size: str
) -> tuple[MediaDescription | None, MediaDescription | None]:
    """Pick the audio line and the one video line to accept from an offer.

    Some gateways offer one video line per size. The order in which clients
    preview can affect RTP delivery even at different sizes (#52).
    """
    usable = [m for m in offer.medias if _can_accept_media(m)]
    audio = next((m for m in usable if m.media == "audio"), None)
    videos = [m for m in usable if m.media == "video"]
    video = next(
        (
            m
            for m in videos
            if video_size != RING_VIDEO_SIZE_FIRST
            and _offered_video_size(m) == video_size
        ),
        videos[0] if videos else None,
    )
    return audio, video


def _build_answer_sdp(
    offer: ParsedSdp,
    *,
    username: str,
    media_ip: str,
    audio_port: int,
    video_port: int,
    local_send_keys: MediaEncryptionKeys | None = None,
    video_size: str = RING_VIDEO_SIZE_FIRST,
) -> str:
    """Build a conservative SDP answer for an incoming door-station INVITE.

    The answer keeps every offered line in order, as SDP offer/answer
    requires, and rejects the ones not taken with port 0.
    """
    sid = int(time.time() * 1000)
    lines = [
        "v=0",
        f"o={username} {sid} {sid} IN IP4 {media_ip}",
        "s=Talk",
        f"c=IN IP4 {media_ip}",
        "b=AS:380",
        "t=0 0",
    ]

    audio_desc, video_desc = _answer_medias(offer, video_size)
    if audio_desc is None and video_desc is None:
        raise ValueError("No compatible media in the incoming offer")
    for desc in offer.medias:
        if desc is audio_desc:
            _append_audio_answer(lines, desc, audio_port, local_send_keys)
        elif desc is video_desc:
            _append_video_answer(lines, desc, video_port, local_send_keys)
        else:
            formats = " ".join(str(pt) for pt in desc.payload_types) or "0"
            lines.append(f"m={desc.media} 0 {desc.proto or 'RTP/AVP'} {formats}")

    lines.append("")
    return "\r\n".join(lines)


def _append_audio_answer(
    lines: list[str],
    desc: MediaDescription,
    port: int,
    local_send_keys: MediaEncryptionKeys | None,
) -> None:
    pt = desc.pcma_payload_type
    assert pt is not None
    lines.extend(
        [
            f"m=audio {port} {desc.proto} {pt}",
            f"a=rtpmap:{pt} PCMA/8000",
            "a=ptime:20",
            f"a={desc.answer_direction}",
        ]
    )
    if desc.rtcp_mux:
        lines.append("a=rtcp-mux")
    _append_abb_encryption_attributes(
        lines,
        desc,
        local_send_keys.audio if local_send_keys is not None else None,
    )


def _append_video_answer(
    lines: list[str],
    desc: MediaDescription,
    port: int,
    local_send_keys: MediaEncryptionKeys | None,
) -> None:
    payload = _preferred_payload(desc, ("H264/90000",))
    if payload is None:
        return
    pt, rtpmap, fmtp, proto, rtcp_mux = payload
    lines.extend(
        [
            f"m=video {port} {proto} {pt}",
            f"a=rtpmap:{pt} {rtpmap or 'H264/90000'}",
        ]
    )
    if fmtp:
        lines.append(f"a=fmtp:{pt} {fmtp}")
    lines.append(f"a={desc.answer_direction}")
    if rtcp_mux:
        lines.append("a=rtcp-mux")
    _append_abb_encryption_attributes(
        lines,
        desc,
        local_send_keys.video if local_send_keys is not None else None,
    )


def _append_abb_encryption_attributes(
    lines: list[str],
    description: MediaDescription,
    local_send_key: bytes | None = None,
) -> None:
    """Answer ABB's per-media encryption negotiation without exposing keys."""
    if not description.abb_encrypt:
        return
    if description.crypto_tag is not None:
        if (
            len(description.crypto_inline_key) not in (16, 24, 32)
            or b"\x00" in description.crypto_inline_key
        ):
            raise ValueError("invalid SDP crypto key")
        answer_key = (
            local_send_key
            if local_send_key is not None
            else description.crypto_inline_key
        )
        if len(answer_key) != 16 or not all(0x20 <= byte < 0x7F for byte in answer_key):
            raise ValueError("invalid local SDP crypto key")
        encoded_key = base64.b64encode(answer_key).decode("ascii")
        attribute = (
            f"a=crypto:{description.crypto_tag} {description.crypto_suite} "
            f"inline:{encoded_key}"
        )
        if description.crypto_params:
            attribute += f" {description.crypto_params}"
        lines.append(attribute)
        return
    if len(description.abb_encrypt_key) not in (16, 24, 32):
        raise ValueError("invalid ABB media encryption key length")
    lines.extend(
        (
            "a=abb_encrypt:1",
            "a=abb_encrypt_key:" + description.abb_encrypt_key.decode("utf-8"),
        )
    )


# ---------------------------------------------------------------------------
# Listener.
# ---------------------------------------------------------------------------


class SipListener:
    """Long-lived SIP REGISTER + INVITE observer.

    Lifecycle: :py:meth:`start` schedules a background task that connects to
    the gateway, registers, and reads frames until cancelled.  The task is
    self-healing — disconnects trigger reconnection with exponential
    backoff.  :py:meth:`stop` cancels the task and tears down the socket.
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        domain: str,
        *,
        port: int = 5061,
        transport: str = "tls",
        on_ring: RingCallback | None = None,
        on_ring_end: Callable[[str, str], None] | None = None,
        on_state_change: Callable[[str], None] | None = None,
        on_frame: FrameCallback | None = None,
        on_message: MessageCallback | None = None,
        on_message_diagnostic: FrameCallback | None = None,
        custom_media_crypto: bool = False,
        ring_video_size: str = RING_VIDEO_SIZE_FIRST,
        on_auth_rejected: Callable[[], None] | None = None,
    ) -> None:
        if transport not in ("tls", "tcp"):
            raise ValueError("transport must be 'tls' or 'tcp'")
        self.host = host
        self.username = username
        self.password = password
        self.domain = domain
        self.port = port
        self.transport = transport
        self._on_ring = on_ring
        self._on_ring_end = on_ring_end
        self._ring_timers: dict[str, asyncio.Task[None]] = {}
        self._on_state_change = on_state_change
        self._on_frame = on_frame
        self._on_message = on_message
        self._on_message_diagnostic = on_message_diagnostic
        # With this set, a REGISTER the server rejects for its credentials
        # ends the listener instead of being retried: the same password
        # cannot succeed, and a server may lock an account that keeps failing.
        self._on_auth_rejected = on_auth_rejected
        self._message_diagnostics_until = 0.0
        self.custom_media_crypto = custom_media_crypto
        # Read on each accepted ring, so an options change applies to the next.
        self.ring_video_size = ring_video_size

        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._local_ip: str = ""
        self._local_port: int = 0
        self._reg_cseq: int = 0
        self._state = "stopped"
        # Map Call-ID -> last INVITE frame so CANCEL can echo the right Vias.
        self._open_invites: dict[str, _SipFrame] = {}
        self._accepted_dialogs: dict[str, _AcceptedDialog] = {}
        self._ended_dialog_reasons: dict[str, str] = {}
        self._dialog_cseq = 1
        self._dialog_lock = asyncio.Lock()

    # ----- Public lifecycle -----

    def enable_message_diagnostics(self, duration: int) -> None:
        """Publish sanitized MESSAGE bodies temporarily; zero disables it."""
        if type(duration) is not int or not 0 <= duration <= MAX_MESSAGE_DIAGNOSTICS_SECONDS:
            raise ValueError("MESSAGE diagnostic duration must be 0-600 seconds")
        self._message_diagnostics_until = time.monotonic() + duration if duration else 0.0

    @property
    def state(self) -> str:
        """Return the current high-level listener state."""
        return self._state

    def _pending_invite(self, station_id: str) -> "_SipFrame | None":
        """Only an untargeted request can take the sole outstanding ring."""
        station_id = str(station_id or "").strip()
        now = time.time()
        for call_id, frame in list(self._open_invites.items()):
            if now - self._invite_received_at(frame) > _RING_WINDOW_SECONDS:
                self._open_invites.pop(call_id, None)
                self._end_ring(call_id, "expired")
                continue
            if station_id and self._frame_station_id(frame) == station_id:
                return frame
        if not station_id and len(self._open_invites) == 1:
            return next(iter(self._open_invites.values()))
        return None

    @property
    def has_calls_in_progress(self) -> bool:
        """Return whether any incoming call still rings or is accepted."""
        now = time.time()
        return bool(self._accepted_dialogs) or any(
            now - self._invite_received_at(frame) <= _RING_WINDOW_SECONDS
            for frame in list(self._open_invites.values())
        )

    def has_call_with_station(self, station_id: str) -> bool:
        """Return whether this station rings, or HA holds its answered call."""
        station_id = str(station_id or "").strip()
        if not station_id:
            return False
        return self.is_station_ringing_unanswered(station_id) or any(
            dialog.call.answered
            and not dialog.ended_event.is_set()
            and self._frame_station_id(dialog.invite) == station_id
            for dialog in list(self._accepted_dialogs.values())
        )

    def pending_call_for_station(self, station_id: str) -> bool:
        """Return whether an unanswered INVITE is pending for this station."""
        return self._pending_invite(station_id) is not None

    def has_pending_call_for_station(self, station_id: str) -> bool:
        """Return whether an unanswered INVITE explicitly matches this station."""
        return bool(str(station_id or "").strip()) and self.pending_call_for_station(station_id)

    def is_station_ringing_unanswered(self, station_id: str) -> bool:
        """Return whether this station rings and nobody has answered it yet.

        Counts a pending INVITE and a ring that HA holds in preview: both end
        with the gateway's CANCEL. A ring HA released (480) does not count,
        because HA then gets no signal when it ends.
        """
        station_id = str(station_id or "").strip()
        if not station_id:
            return False
        now = time.time()
        return self.has_pending_call_for_station(station_id) or any(
            not dialog.call.answered
            and now - self._invite_received_at(dialog.invite) <= _RING_WINDOW_SECONDS
            and self._frame_station_id(dialog.invite) == station_id
            for dialog in self._accepted_dialogs.values()
        )

    async def accept_pending_call(
        self,
        *,
        station_id: str,
        media_ip: str,
        audio_port: int,
        video_port: int,
        preview: bool = False,
    ) -> AcceptedIncomingCall | None:
        """Take a pending door-station INVITE with local RTP ports.

        With ``preview`` the call is left in early media, as the vendor app
        does while it rings: video arrives, the other stations keep ringing,
        and :meth:`answer_previewed_call` picks up later.
        """
        async with self._dialog_lock:
            if self._writer is None or self._writer.is_closing():
                return None
            frame = self._pending_invite(station_id)
            if frame is None:
                return None

            call_id = _header(frame.headers, "Call-ID")
            offer = parse_sdp(frame.body, custom_media_crypto=self.custom_media_crypto)
            _LOGGER.info(
                "[abb] listener: SDP encryption metadata media_count=%d "
                "crypto_attrs=%d crypto_parsed_media=%d "
                "crypto_activated_media=%d audio_key_bytes=%d "
                "video_key_bytes=%d custom_crypto=%s",
                len(offer.medias),
                offer.crypto_attribute_count,
                sum(1 for media in offer.medias if media.crypto_tag is not None),
                sum(1 for media in offer.medias if media.abb_encrypt),
                next(
                    (
                        len(media.crypto_inline_key)
                        for media in offer.medias
                        if media.media == "audio" and media.abb_encrypt
                    ),
                    0,
                ),
                next(
                    (
                        len(media.crypto_inline_key)
                        for media in offer.medias
                        if media.media == "video" and media.abb_encrypt
                    ),
                    0,
                ),
                self.custom_media_crypto,
            )
            for media in offer.medias:
                if media.crypto_attribute_count == 0:
                    continue
                _LOGGER.info(
                    "[abb] listener: SDP crypto descriptor media_kind=%s "
                    "proto=%s tag=%d suite=%s b64_len=%d decoded_len=%d "
                    "printable_bool=%s has_session_params=%s activated=%s",
                    media.media,
                    media.proto,
                    media.crypto_tag or 0,
                    media.crypto_suite or "none",
                    media.crypto_b64_length,
                    len(media.crypto_inline_key),
                    media.crypto_key_printable,
                    media.crypto_has_session_params,
                    media.abb_encrypt,
                )
            video_size = self.ring_video_size
            audio_desc, video_desc = _answer_medias(offer, video_size)
            selected = [m for m in (audio_desc, video_desc) if m is not None]
            directional_crypto = (
                self.custom_media_crypto
                and bool(selected)
                and all(
                    media.abb_encrypt and media.crypto_tag is not None
                    for media in selected
                )
            )
            local_send_keys = (
                generate_media_encryption_keys() if directional_crypto else None
            )
            answer = _build_answer_sdp(
                offer,
                username=self.username,
                media_ip=media_ip,
                audio_port=audio_port,
                video_port=video_port,
                local_send_keys=local_send_keys,
                video_size=video_size,
            )
            _LOGGER.info(
                "[abb] listener: accepting video %s (requested %s, offered %s)",
                _offered_video_size(video_desc) if video_desc else "none",
                video_size,
                ", ".join(
                    _offered_video_size(m) or "?"
                    for m in offer.medias
                    if m.media == "video" and m.port > 0
                ),
            )
            # The media session must use the lines HA accepted, not the
            # other offered sizes.
            negotiated = ParsedSdp(
                session_ip=offer.session_ip,
                medias=selected,
                crypto_attribute_count=offer.crypto_attribute_count,
            )
            _LOGGER.debug("[abb] listener: SDP offer: %s", sdp_for_log(frame.body))
            _LOGGER.debug("[abb] listener: SDP answer: %s", sdp_for_log(answer))
            local_tag = uuid.uuid4().hex[:8]
            local_contact = (
                f"<sip:{self.username}@{self._local_ip}:{self._local_port};"
                f"transport={self.transport}>"
            )
            from_header = _header(frame.headers, "From")
            to_header = _header(frame.headers, "To")
            to_with_tag = (
                to_header if ";tag=" in to_header else f"{to_header};tag={local_tag}"
            )
            remote_contact = _contact_uri(_header(frame.headers, "Contact"))
            caller_match = re.search(r"<([^>]+)>", from_header)
            caller_uri = caller_match.group(1) if caller_match else from_header
            accepted = AcceptedIncomingCall(
                caller_uri=caller_uri,
                caller_user=_user_from_uri(caller_uri),
                call_id=call_id,
                local_tag=local_tag,
                remote_tag=_tag_from_header(from_header),
                invite_cseq=_cseq_number(_header(frame.headers, "CSeq")),
                remote_contact=remote_contact,
                local_contact=local_contact,
                from_header=from_header,
                to_header=to_with_tag,
                remote_sdp=negotiated,
                audio_local_port=audio_port,
                video_local_port=video_port,
                local_send_keys=local_send_keys,
                answered=False,
            )
            answer_headers = [
                f"Contact: {local_contact}",
                (
                    "Allow: INVITE, ACK, CANCEL, OPTIONS, MESSAGE, INFO, REFER, "
                    "BYE, NOTIFY, PRACK, UPDATE, SUBSCRIBE"
                ),
                "Supported: replaces, outbound",
                "Content-Type: application/sdp",
            ]
            dialog = _AcceptedDialog(
                call=accepted,
                invite=frame,
                answer_headers=answer_headers,
                answer_body=answer,
            )
            self._ended_dialog_reasons.pop(call_id, None)
            self._open_invites.pop(call_id)
            self._accepted_dialogs[call_id] = dialog
            # The vendor app is in early media (183 with SDP) before it sends
            # the 200 OK. A gateway that got only the 200 OK acknowledged it
            # but bridged no audio and left the indoor station ringing (#40).
            try:
                await self._respond(
                    self._writer,
                    frame,
                    183,
                    "Session Progress",
                    to_tag=local_tag,
                    extra_headers=answer_headers,
                    body=answer,
                )
            except asyncio.CancelledError:
                if not dialog.ended_event.is_set():
                    await self._release_preview(dialog, "local_release")
                raise
            except OSError:
                self._end_ring(call_id, "disconnected")
                self._finish_accepted_dialog(call_id, "listener_disconnected")
                raise
            # The reader can receive CANCEL while the 183 is draining.
            if dialog.ended_event.is_set():
                return None
            if preview:
                _LOGGER.info(
                    "[abb] Previewing incoming call station=%s call_id=%s "
                    "audio_port=%d video_port=%d",
                    station_id,
                    call_id,
                    audio_port,
                    video_port,
                )
                return accepted
        return accepted if await self.answer_previewed_call(call_id) else None

    async def answer_previewed_call(self, call_id: str) -> bool:
        """Pick up a previewed call; False when it already ended."""
        dialog = None
        try:
            async with self._dialog_lock:
                dialog = self._accepted_dialogs.get(call_id)
                if dialog is None or self._writer is None or self._writer.is_closing():
                    return False
                if dialog.call.answered:
                    return True
                # CANCEL cannot undo a 200 that is already on the wire.
                dialog.call.answered = True
                await self._respond(
                    self._writer, dialog.invite, 200, "OK",
                    to_tag=dialog.call.local_tag,
                    extra_headers=dialog.answer_headers,
                    body=dialog.answer_body,
                )
                self._end_ring(call_id, "answered")
                _LOGGER.info("[abb] Answered incoming call call_id=%s", call_id)
            return await self._wait_for_ack(dialog)
        except asyncio.CancelledError:
            if dialog is not None:
                # The media session may not have received the call ID yet.
                self._end_ring(call_id, "answered")
                await self.hangup_accepted_call(call_id)
            raise
        except OSError:
            self._end_ring(call_id, "disconnected")
            self._finish_accepted_dialog(call_id, "listener_disconnected")
            raise

    async def _wait_for_ack(self, dialog: _AcceptedDialog) -> bool:
        """Wait briefly for the ACK; False when the call ended meanwhile."""
        call = dialog.call
        try:
            await asyncio.wait_for(dialog.ack_event.wait(), timeout=3.0)
            if dialog.ack_received:
                _LOGGER.info("[abb] Incoming call ACK received call_id=%s", call.call_id)
        except asyncio.TimeoutError:
            _LOGGER.warning(
                "[abb] Incoming call ACK not received within timeout call_id=%s; "
                "continuing media setup",
                call.call_id,
            )
        if dialog.ended_event.is_set():
            _LOGGER.warning(
                "[abb] Incoming call ended while waiting for ACK call_id=%s reason=%s",
                call.call_id,
                dialog.end_reason,
            )
            return False
        call.ack_received = dialog.ack_received
        return True

    async def wait_accepted_call_end(self, call_id: str) -> str:
        """Wait until an accepted incoming call ends; return the end reason."""
        dialog = self._accepted_dialogs.get(call_id)
        if dialog is None:
            return self._ended_dialog_reasons.get(call_id, "not_found")
        await dialog.ended_event.wait()
        return dialog.end_reason or "ended"

    async def _release_preview(self, dialog: _AcceptedDialog, reason: str) -> None:
        # A 4xx closes only this branch. A 6xx declines for everyone.
        self._finish_accepted_dialog(dialog.call.call_id, reason)
        if self._writer is not None and not self._writer.is_closing():
            await self._respond(
                self._writer, dialog.invite, 480, "Temporarily Unavailable",
                to_tag=dialog.call.local_tag,
            )

    async def hangup_accepted_call(self, call_id: str) -> None:
        """End an incoming call this listener accepted or is previewing."""
        async with self._dialog_lock:
            dialog = self._accepted_dialogs.get(call_id)
            if dialog is None or self._writer is None or self._writer.is_closing():
                return
            call = dialog.call
            if not call.answered:
                await self._release_preview(dialog, "local_release")
                _LOGGER.info("[abb] Released previewed incoming call %s", call_id)
                return
            target, routes = dialog_request(
                call.remote_contact or call.caller_uri,
                _all_headers(dialog.invite.headers, "Record-Route"),
                incoming=True,
            )
            branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
            cseq = self._dialog_cseq
            self._dialog_cseq += 1
            headers = [
                (
                    f"Via: SIP/2.0/{self.transport.upper()} "
                    f"{self._local_ip}:{self._local_port};branch={branch};rport"
                ),
                "Max-Forwards: 70",
                f"From: {call.to_header}",
                f"To: {call.from_header}",
                f"Call-ID: {call.call_id}",
                f"CSeq: {cseq} BYE",
                *routes,
                f"Contact: {call.local_contact}",
                f"User-Agent: {USER_AGENT}",
            ]
            self._finish_accepted_dialog(call_id, "local_bye")
            await self._send_request(self._writer, "BYE", target, headers, "")
            _LOGGER.info("[abb] Sent BYE for accepted incoming call %s", call_id)

    def start(self, hass: "HomeAssistant" | None = None) -> None:
        """Schedule the listener loop.  Idempotent.

        Pass ``hass`` so the task is registered with HA's task tracking and
        survives the chaotic startup window properly; without it we fall
        back to a bare ``asyncio.create_task`` which can be starved during
        HA boot when many integrations are coming up at once.
        """
        if self._task is not None and not self._task.done():
            return
        self._stop_event.clear()
        if hass is not None:
            self._task = hass.async_create_background_task(
                self._main_loop(), name="abb_welcome_sip_listener"
            )
        else:
            self._task = asyncio.create_task(
                self._main_loop(), name="abb_welcome_sip_listener"
            )

    async def stop(self) -> None:
        """Cancel the listener loop and close the socket.

        If we're currently registered, try to send a graceful ``REGISTER``
        with ``Expires: 0`` first so the gateway drops our binding
        immediately instead of keeping a dead Contact in its forking list
        until the original Expires window runs out.  Best-effort — we
        absorb any failure to avoid blocking unload.
        """
        self._message_diagnostics_until = 0.0
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        self._set_state("stopped")

    # ----- Internal -----

    def _set_state(self, new_state: str) -> None:
        if new_state != self._state:
            _LOGGER.info("[abb] SIP listener state: %s -> %s", self._state, new_state)
            self._state = new_state
            if self._on_state_change is not None:
                try:
                    self._on_state_change(new_state)
                except Exception as err:  # noqa: BLE001
                    _LOGGER.debug("on_state_change raised: %s", err)

    async def _main_loop(self) -> None:
        attempt = 0
        while not self._stop_event.is_set():
            try:
                self._set_state("connecting")
                await self._connect_register_and_read()
                attempt = 0  # successful run resets the backoff
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                if self._state == "registered":
                    attempt = 0
                self._set_state("disconnected")
                if (
                    self._on_auth_rejected is not None
                    and isinstance(err, RegisterRejectedError)
                    and err.status_code in (401, 403, 407)
                ):
                    _LOGGER.warning(
                        "[abb] SIP listener: account rejected (code %d); "
                        "not retrying",
                        err.status_code,
                    )
                    self._on_auth_rejected()
                    break
                delay = RECONNECT_BACKOFF[min(attempt, len(RECONNECT_BACKOFF) - 1)]
                label, code = _listener_error_label(err)
                _LOGGER.warning(
                    "[abb] SIP listener error (%s, code %d); reconnecting in %ds",
                    label,
                    code,
                    delay,
                    # Only an unclassified failure needs its traceback.
                    exc_info=label == "unexpected",
                )
                attempt += 1
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
                    break  # stop_event fired during sleep
                except asyncio.TimeoutError:
                    continue

    async def _connect_register_and_read(self) -> None:
        ssl_ctx = _build_ssl_context() if self.transport == "tls" else None
        async with asyncio.timeout(REGISTER_RESPONSE_TIMEOUT):
            reader, writer = await asyncio.open_connection(
                self.host, self.port, ssl=ssl_ctx
            )
        self._reader = reader
        self._writer = writer
        try:
            local_ip, local_port = writer.get_extra_info("sockname")[:2]
            self._local_ip = local_ip
            self._local_port = local_port
            cseq = 1
            cseq = await self._do_register(
                reader, writer, local_ip, local_port, cseq, DEFAULT_EXPIRES
            )
            self._reg_cseq = cseq
            self._set_state("registered")

            # Schedule periodic re-REGISTER.
            refresh_in = max(60, DEFAULT_EXPIRES - REFRESH_MARGIN)
            next_refresh = asyncio.get_running_loop().time() + refresh_in

            while not self._stop_event.is_set():
                # Only interrupt the wait for headers. Once the header has
                # been consumed its body belongs to this frame, even when a
                # REGISTER refresh falls between two TCP segments.
                if asyncio.get_running_loop().time() >= next_refresh:
                    cseq = await self._do_register(
                        reader, writer, local_ip, local_port, cseq + 1, DEFAULT_EXPIRES
                    )
                    self._reg_cseq = cseq
                    next_refresh = asyncio.get_running_loop().time() + refresh_in
                    continue

                try:
                    async with asyncio.timeout_at(next_refresh):
                        head = await read_sip_head(reader)
                except TimeoutError:
                    continue
                frame = await self._read_frame(reader, head=head)
                await self._dispatch(frame, writer, local_ip, local_port)
        finally:
            stopping = self._stop_event.is_set()
            if stopping and self._state == "registered":
                # This task owns the only reader. A second reader in stop()
                # would race the idle read for the deregistration challenge.
                try:
                    async with asyncio.timeout(2):
                        await self._deregister()
                except (OSError, EOFError, RuntimeError, asyncio.LimitOverrunError) as err:
                    _LOGGER.debug("[abb] deregister on stop failed: %s", err)
            self._reader = None
            self._writer = None
            # Rings of the lost connection can no longer be answered, and their
            # CANCEL may never arrive: keeping them would report a stale ring.
            self._open_invites.clear()
            for call_id in list(self._ring_timers):
                self._end_ring(call_id, "disconnected")
            for call_id in list(self._accepted_dialogs):
                self._finish_accepted_dialog(
                    call_id, "listener_stopped" if stopping else "listener_disconnected"
                )
            try:
                writer.close()
                async with asyncio.timeout(2):
                    await writer.wait_closed()
            except (OSError, ssl.SSLError):
                pass

    # ----- REGISTER -----

    def _transport_param(self) -> str:
        return f";transport={self.transport}" if self.transport == "tls" else ""

    async def _do_register(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        local_ip: str,
        local_port: int,
        cseq: int,
        expires: int,
    ) -> int:
        """Send REGISTER, handle 401 challenge, return last CSeq used."""
        transport = self.transport.upper()
        tparam = self._transport_param()
        reg_uri = f"sip:{self.domain}{tparam}"
        from_tag = uuid.uuid4().hex[:8]
        call_id = uuid.uuid4().hex[:16] + "@" + self.domain
        contact = (
            f"<sip:{self.username}@{local_ip}:{local_port};transport={self.transport}>"
        )
        branch = "z9hG4bK-" + uuid.uuid4().hex[:12]

        base_headers = [
            f"Via: SIP/2.0/{transport} {local_ip}:{local_port};branch={branch};rport",
            "Max-Forwards: 70",
            f"From: <sip:{self.username}@{self.domain}{tparam}>;tag={from_tag}",
            f"To: <sip:{self.username}@{self.domain}{tparam}>",
            f"Call-ID: {call_id}",
            f"CSeq: {cseq} REGISTER",
            f"Contact: {contact}",
            f"Expires: {expires}",
            f"User-Agent: {USER_AGENT}",
        ]
        await self._send_request(writer, "REGISTER", reg_uri, base_headers, "")

        frame = await self._read_register_response(
            reader, call_id, cseq, writer, local_ip, local_port
        )
        if frame.status_code in (401, 407):
            auth = digest_authorization(
                self.username, self.password, "REGISTER", reg_uri, frame.status_code, frame.headers
            )
            cseq += 1
            new_branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
            base_headers[0] = (
                f"Via: SIP/2.0/{transport} {local_ip}:{local_port};"
                f"branch={new_branch};rport"
            )
            base_headers[5] = f"CSeq: {cseq} REGISTER"
            base_headers.append(auth)
            await self._send_request(writer, "REGISTER", reg_uri, base_headers, "")
            frame = await self._read_register_response(
                reader, call_id, cseq, writer, local_ip, local_port
            )

        if frame.status_code != 200:
            raise RegisterRejectedError(frame.status_code or 0)
        _LOGGER.info(
            "[abb] SIP listener registered as %s on %s:%d (Expires=%d)",
            self.username,
            self.host,
            self.port,
            expires,
        )
        return cseq

    async def _read_register_response(
        self,
        reader: asyncio.StreamReader,
        call_id: str,
        cseq: int,
        writer: asyncio.StreamWriter,
        local_ip: str,
        local_port: int,
    ) -> "_SipFrame":
        try:
            async with asyncio.timeout(REGISTER_RESPONSE_TIMEOUT):
                return await self._read_final_response(
                    reader,
                    call_id=call_id,
                    cseq_number=cseq,
                    cseq_method="REGISTER",
                    writer=writer,
                    local_ip=local_ip,
                    local_port=local_port,
                )
        except TimeoutError as err:
            raise RegisterTimeoutError(
                f"No final REGISTER response within {REGISTER_RESPONSE_TIMEOUT}s"
            ) from err

    async def _deregister(self) -> None:
        """Send a REGISTER with Expires:0 so the gateway drops our binding now.

        Without this, every restart leaves a stale Contact in the gateway's
        forking list until its Expires window runs out (up to 10 min on the
        reference firmware), causing the gateway to fork incoming INVITEs
        to dead sockets and waste tens of milliseconds per ring.
        """
        if self._reader is None or self._writer is None:
            return
        if not self._local_ip or not self._local_port:
            return
        await self._do_register(
            self._reader,
            self._writer,
            self._local_ip,
            self._local_port,
            self._reg_cseq + 1,
            0,
        )
        _LOGGER.info("[abb] SIP listener de-registered (Expires=0)")

    # ----- Inbound dispatch -----

    def _emit_frame(self, direction: str, frame: "_SipFrame") -> None:
        """Notify the on_frame callback (HA bus) about a frame in either direction."""
        if self._on_frame is None:
            return
        try:
            payload = _summarise_frame(frame)
            payload["direction"] = direction  # "in" or "out"
            payload["received_at"] = time.time()
            self._on_frame(payload)
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("[abb] on_frame callback raised: %s", err)

    def _emit_message(self, frame: "_SipFrame") -> None:
        """Deliver raw MESSAGEs internally and opt-in sanitized diagnostics."""
        if self._on_message is not None:
            try:
                self._on_message(frame)
            except Exception as err:  # noqa: BLE001
                _LOGGER.debug("[abb] on_message callback raised: %s", err)
        if (self._on_message_diagnostic is not None
                and time.monotonic() < self._message_diagnostics_until):
            self._on_message_diagnostic({
                **redact_message_body(frame.body),
                "body_bytes": len(frame.body),
                "received_at": time.time(),
            })

    async def _dispatch(
        self,
        frame: "_SipFrame",
        writer: asyncio.StreamWriter,
        local_ip: str,
        local_port: int,
    ) -> None:
        self._emit_frame("in", frame)
        method = frame.method
        if method == "INVITE":
            await self._handle_invite(frame, writer, local_ip, local_port)
        elif method == "OPTIONS":
            await self._respond(writer, frame, 200, "OK")
        elif method == "MESSAGE":
            # Some gateways push status MESSAGEs (e.g. door-open broadcasts).
            # Raw frames remain internal. Regular frame events contain only
            # metadata; explicitly enabled diagnostics get a sanitized body.
            self._emit_message(frame)
            _LOGGER.debug("[abb] Inbound MESSAGE (%d body bytes)", len(frame.body))
            await self._respond(writer, frame, 200, "OK")
        elif method == "NOTIFY":
            await self._respond(writer, frame, 200, "OK")
        elif method == "CANCEL":
            # 200 OK to the CANCEL itself, then 487 Request Terminated to the
            # original INVITE so the gateway closes the transaction cleanly.
            call_id = _header(frame.headers, "Call-ID")
            invite = self._open_invites.get(call_id)
            previewed = self._accepted_dialogs.get(call_id)
            original = invite or (previewed.invite if previewed else None)
            if original is None or _header(frame.headers, "CSeq").split() != [
                str(_cseq_number(_header(original.headers, "CSeq"))), "CANCEL"
            ]:
                await self._respond(writer, frame, 481, "Call/Transaction Does Not Exist")
                return
            # Retire the pending invitation before the first drain so that
            # a concurrent camera open cannot pick up a cancelled call.
            tag = previewed.call.local_tag if previewed else uuid.uuid4().hex[:8]
            if invite is not None:
                self._open_invites.pop(call_id, None)
                self._end_ring(call_id, "cancelled")
            elif previewed is not None and not previewed.call.answered:
                self._finish_accepted_dialog(call_id, "remote_cancel")
            else:
                await self._respond(writer, frame, 200, "OK", to_tag=tag)
                return
            await self._respond(writer, frame, 200, "OK", to_tag=tag)
            await self._respond(writer, original, 487, "Request Terminated", to_tag=tag)
        elif method == "BYE":
            self._finish_accepted_dialog(
                _header(frame.headers, "Call-ID"), "remote_bye"
            )
            await self._respond(writer, frame, 200, "OK")
        elif method == "ACK":
            dialog = self._accepted_dialogs.get(_header(frame.headers, "Call-ID"))
            if dialog is not None and _header(frame.headers, "CSeq").split() == [
                str(dialog.call.invite_cseq), "ACK"
            ]:
                dialog.ack_received = True
                dialog.call.ack_received = True
                dialog.ack_event.set()
            # ACKs are fire-and-forget.
        elif frame.is_response:
            # Stray response for a transaction we no longer track — ignore.
            _LOGGER.debug(
                "[abb] Stray response: %s (CSeq=%s)",
                frame.start_line,
                _header(frame.headers, "CSeq"),
            )
        else:
            _LOGGER.debug("[abb] Unhandled SIP method %s", method)

    async def _handle_invite(
        self,
        frame: "_SipFrame",
        writer: asyncio.StreamWriter,
        local_ip: str,
        local_port: int,
    ) -> None:
        call_id = _header(frame.headers, "Call-ID")
        dialog = self._accepted_dialogs.get(call_id)
        if dialog is not None:
            if _header(frame.headers, "CSeq").split() != [str(dialog.call.invite_cseq), "INVITE"]:
                # This is a renegotiation. Keep the existing media and avoid
                # publishing a second doorbell press for the same dialog.
                await self._respond(
                    writer, frame, 488, "Not Acceptable Here", to_tag=dialog.call.local_tag
                )
                return
            await self._respond(
                writer, frame,
                200 if dialog.call.answered else 183,
                "OK" if dialog.call.answered else "Session Progress",
                to_tag=dialog.call.local_tag,
                extra_headers=dialog.answer_headers,
                body=dialog.answer_body,
            )
            return
        if call_id in self._open_invites:
            await self._respond(writer, frame, 100, "Trying")
            return
        from_header = _header(frame.headers, "From")
        caller_uri = re.search(r"<([^>]+)>", from_header)
        caller = caller_uri.group(1) if caller_uri else from_header
        call = IncomingCall(
            caller_uri=caller,
            caller_user=_user_from_uri(caller),
            call_id=call_id,
            from_header=from_header,
            to_header=_header(frame.headers, "To"),
            via_header=_header(frame.headers, "Via"),
            cseq=_header(frame.headers, "CSeq"),
            raw_invite=frame.raw,
            received_at=time.time(),
        )
        _LOGGER.info(
            "[abb] Incoming INVITE from %s (call_id=%s)",
            call.caller_uri,
            call.call_id,
        )

        # Remember the INVITE so we can issue 487 if a CANCEL arrives later.
        self._open_invites[call.call_id] = frame
        self._ring_timers[call_id] = asyncio.create_task(self._expire_ring(call_id))

        # 100 Trying is purely informational — it acknowledges receipt over
        # an unreliable transport and doesn't claim or reject the call.
        # We send no further response: no 180 Ringing, no 200 OK, no 4xx/6xx.
        # That keeps us a silent observer; the gateway continues to fork the
        # INVITE to the indoor stations and other apps without interference.
        await self._respond(writer, frame, 100, "Trying")

        if self._on_ring is not None:
            try:
                result = self._on_ring(call)
                if asyncio.iscoroutine(result):
                    await result
            except Exception as err:  # noqa: BLE001
                _LOGGER.exception("[abb] on_ring callback raised: %s", err)

    async def _respond(
        self,
        writer: asyncio.StreamWriter,
        frame: "_SipFrame",
        code: int,
        reason: str,
        *,
        to_tag: str | None = None,
        extra_headers: list[str] | None = None,
        body: str = "",
    ) -> None:
        lines = [f"SIP/2.0 {code} {reason}"]
        out_headers: list[tuple[str, str]] = []
        # SIP requires the response to echo Via, From, To, Call-ID and CSeq.
        for via in _all_headers(frame.headers, "Via"):
            lines.append(f"Via: {via}")
            out_headers.append(("Via", via))
        # A 2xx or dialog-forming provisional response to an INVITE establishes
        # the dialog's route set. Echo every Record-Route value in wire order so
        # the caller's ACK and subsequent in-dialog requests return over the
        # registered SIP route. 100 Trying forms no dialog.
        if frame.method == "INVITE" and 100 < code < 300:
            for route in _all_headers(frame.headers, "Record-Route"):
                lines.append(f"Record-Route: {route}")
                out_headers.append(("Record-Route", route))
        from_value = _header(frame.headers, "From")
        lines.append(f"From: {from_value}")
        out_headers.append(("From", from_value))
        to_value = _header(frame.headers, "To")
        if code != 100 and ";tag=" not in to_value.lower():
            to_value = f"{to_value};tag={to_tag or uuid.uuid4().hex[:8]}"
        lines.append(f"To: {to_value}")
        out_headers.append(("To", to_value))
        call_id = _header(frame.headers, "Call-ID")
        lines.append(f"Call-ID: {call_id}")
        out_headers.append(("Call-ID", call_id))
        cseq = _header(frame.headers, "CSeq")
        lines.append(f"CSeq: {cseq}")
        out_headers.append(("CSeq", cseq))
        lines.append(f"User-Agent: {USER_AGENT}")
        out_headers.append(("User-Agent", USER_AGENT))
        if extra_headers:
            for header in extra_headers:
                lines.append(header)
                if ":" in header:
                    key, value = header.split(":", 1)
                    out_headers.append((key.strip(), value.strip()))
        body_bytes = body.encode("utf-8")
        lines.append(f"Content-Length: {len(body_bytes)}")
        out_headers.append(("Content-Length", str(len(body_bytes))))
        lines.append("")
        lines.append(body)
        wire = "\r\n".join(lines).encode("utf-8")
        writer.write(wire)
        async with asyncio.timeout(REGISTER_RESPONSE_TIMEOUT):
            await writer.drain()
        self._emit_frame(
            "out",
            _SipFrame(
                start_line=f"SIP/2.0 {code} {reason}",
                headers=out_headers,
                body=body_bytes,
                raw=wire,
            ),
        )

    def _invite_received_at(self, frame: "_SipFrame") -> float:
        try:
            return float(getattr(frame, "_received_at", 0.0))
        except (TypeError, ValueError):
            return 0.0

    def _frame_station_id(self, frame: "_SipFrame") -> str:
        from_header = _header(frame.headers, "From")
        station = _user_from_uri(from_header)
        if station:
            return station
        if " " in frame.start_line:
            return _user_from_uri(frame.start_line.split(" ", 2)[1])
        return ""

    async def _expire_ring(self, call_id: str) -> None:
        """Bound a ringing branch even if the gateway never sends CANCEL."""
        await asyncio.sleep(_RING_WINDOW_SECONDS)
        async with self._dialog_lock:
            self._open_invites.pop(call_id, None)
            self._end_ring(call_id, "expired")
            dialog = self._accepted_dialogs.get(call_id)
            if dialog and not dialog.call.answered:
                try:
                    await self._release_preview(dialog, "expired")
                except OSError as err:
                    _LOGGER.warning("[abb] Could not release expired preview: %s", err)

    def _end_ring(self, call_id: str, status: str) -> None:
        """Report how our ringing branch ended, once, independently of media."""
        timer = self._ring_timers.pop(call_id, None)
        if timer is None:
            return
        if timer is not asyncio.current_task():
            timer.cancel()
        if self._on_ring_end is not None:
            self._on_ring_end(call_id, status)

    def _finish_accepted_dialog(self, call_id: str, reason: str) -> None:
        dialog = self._accepted_dialogs.pop(call_id, None)
        self._ended_dialog_reasons[call_id] = reason
        while len(self._ended_dialog_reasons) > 20:
            self._ended_dialog_reasons.pop(next(iter(self._ended_dialog_reasons)))
        if dialog is None:
            return
        dialog.end_reason = reason
        dialog.ended_event.set()
        dialog.ack_event.set()
        if not dialog.call.answered:
            self._end_ring(call_id, "released" if reason == "local_release" else "cancelled")

    async def _send_request(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        uri: str,
        headers: list[str],
        body: str,
    ) -> None:
        body_bytes = body.encode("utf-8")
        lines = [
            f"{method} {uri} SIP/2.0",
            *headers,
            f"Content-Length: {len(body_bytes)}",
            "",
            body,
        ]
        wire = "\r\n".join(lines).encode("utf-8")
        writer.write(wire)
        async with asyncio.timeout(REGISTER_RESPONSE_TIMEOUT):
            await writer.drain()
        # Build a parsed view so on_frame sees a uniform structure.
        parsed_headers: list[tuple[str, str]] = []
        for line in headers:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            parsed_headers.append((key.strip(), value.strip()))
        parsed_headers.append(("Content-Length", str(len(body_bytes))))
        self._emit_frame(
            "out",
            _SipFrame(
                start_line=f"{method} {uri} SIP/2.0",
                headers=parsed_headers,
                body=body_bytes,
                raw=wire,
            ),
        )

    # ----- Frame reader -----

    async def _read_frame(
        self, reader: asyncio.StreamReader, *, head: bytes | None = None
    ) -> "_SipFrame":
        if head is None:
            head = await read_sip_head(reader)
        start_line, headers, length = parse_sip_head(head)
        body = b""
        if length:
            async with asyncio.timeout(REGISTER_RESPONSE_TIMEOUT):
                body = await reader.readexactly(length)
        frame = _SipFrame(
            start_line=start_line, headers=headers, body=body, raw=head + body
        )
        setattr(frame, "_received_at", time.time())
        return frame

    async def _read_final_response(
        self,
        reader: asyncio.StreamReader,
        *,
        call_id: str,
        cseq_number: int,
        cseq_method: str,
        writer: asyncio.StreamWriter,
        local_ip: str,
        local_port: int,
    ) -> "_SipFrame":
        """Return the final response while dispatching unrelated requests."""
        while True:
            frame = await self._read_frame(reader)
            if not frame.is_response:
                if not self._stop_event.is_set():
                    await self._dispatch(frame, writer, local_ip, local_port)
                continue
            self._emit_frame("in", frame)
            if _header(frame.headers, "Call-ID") != call_id:
                continue
            cseq = _header(frame.headers, "CSeq").split()
            if cseq != [str(cseq_number), cseq_method.upper()]:
                continue
            if 100 <= (frame.status_code or 0) < 200:
                continue
            return frame


@dataclass
class _SipFrame:
    """Parsed SIP message (request or response)."""

    start_line: str
    headers: list[tuple[str, str]]
    body: bytes
    raw: bytes

    @property
    def is_response(self) -> bool:
        return self.start_line.startswith("SIP/2.0 ")

    @property
    def method(self) -> str:
        if self.is_response:
            return ""
        return self.start_line.split(" ", 1)[0].upper()

    @property
    def status_code(self) -> int | None:
        if not self.is_response:
            return None
        parts = self.start_line.split()
        if len(parts) < 2:
            return None
        try:
            return int(parts[1])
        except ValueError:
            return None
