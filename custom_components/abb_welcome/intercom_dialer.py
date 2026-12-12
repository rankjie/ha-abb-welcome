"""Async SIP dialer for outbound surveillance/intercom calls.

This is the *outgoing* counterpart to :mod:`sip_listener`: opens a TLS
connection to the gateway, REGISTERs once, then on demand sends an
INVITE to a chosen outdoor-station SIP URI advertising local UDP RTP
ports.  After the gateway answers 200 OK we ACK and the dialog is
established; ``hangup()`` sends BYE.

Adapted from the standalone prototype (intercom_prototype/backend/sip.py)
to run as a regular asyncio task inside HA.  Single connection per
``IntercomDialer`` instance — one dialer per integration entry is enough.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import re
import secrets
import socket
import ssl
import string
import time
import uuid
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field

from .redaction import get_redacting_logger, sdp_for_log
from .sip_transaction import (
    SipChallengeError,
    dialog_request,
    digest_authorization,
    invite_followup_headers,
    parse_sip_head,
    read_sip_head,
)

_LOGGER = get_redacting_logger(__name__)

USER_AGENT = "LinphoneAndroid/3.10.9"
DEFAULT_REGISTER_EXPIRES = 600
INVITE_TIMEOUT = 15.0
INVITE_CLEANUP_TIMEOUT = 3.0
_CAMERA_COUNT_RE = re.compile(r"(?:^|[\s;,])c:(\d+)(?:$|[\s;,])")
_CUSTOM_CRYPTO_SUITE = "AES_CM_128_HMAC_SHA1_32"
_CUSTOM_CRYPTO_KEY_ALPHABET = string.ascii_letters + string.digits


@dataclass
class SipFrame:
    start_line: str
    headers: list[tuple[str, str]]
    body: bytes
    raw: bytes

    @property
    def is_response(self) -> bool:
        return self.start_line.startswith("SIP/2.0 ")

    @property
    def status_code(self) -> int | None:
        if not self.is_response:
            return None
        try:
            return int(self.start_line.split()[1])
        except (IndexError, ValueError):
            return None

    @property
    def method(self) -> str:
        if self.is_response:
            return ""
        return self.start_line.split(" ", 1)[0].upper()

    def header(self, name: str) -> str:
        wanted = name.lower()
        for k, v in self.headers:
            if k.lower() == wanted:
                return v
        return ""

    def all_headers(self, name: str) -> list[str]:
        wanted = name.lower()
        return [v for k, v in self.headers if k.lower() == wanted]


def _header_from_lines(headers: list[str], name: str) -> str:
    wanted = name.lower()
    for line in headers:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip().lower() == wanted:
            return value.strip()
    return ""


async def _read_frame(reader: asyncio.StreamReader) -> SipFrame:
    head = await read_sip_head(reader)
    start, headers, length = parse_sip_head(head)
    body = await reader.readexactly(length) if length else b""
    return SipFrame(start_line=start, headers=headers, body=body, raw=head + body)


@dataclass
class MediaDescription:
    media: str
    port: int
    proto: str
    payload_types: list[int] = field(default_factory=list)
    connection_ip: str = ""
    rtpmap: dict[int, str] = field(default_factory=dict)
    fmtp: dict[int, str] = field(default_factory=dict)
    direction: str = ""  # sendrecv | sendonly | recvonly | inactive
    rtcp_port: int | None = None
    rtcp_ip: str = ""
    rtcp_mux: bool = False
    abb_encrypt: bool = False
    abb_encrypt_key: bytes = field(default=b"", repr=False)
    crypto_attribute_count: int = 0
    crypto_tag: int | None = None
    crypto_suite: str = ""
    crypto_inline_key: bytes = field(default=b"", repr=False)
    crypto_params: str = field(default="", repr=False)
    crypto_b64_length: int = 0
    crypto_key_printable: bool = False
    crypto_has_session_params: bool = False

    @property
    def has_media_destination(self) -> bool:
        # A hold address forbids sending even RTCP (RFC 3264 §8.4).
        return (
            self.connection_ip not in ("", "0.0.0.0")
            and 1 <= self.port <= 65535
            and self.direction != "inactive"
            and (self.rtcp_mux or self.rtcp_port is not None or self.port < 65535)
        )

    @property
    def pcma_payload_type(self) -> int | None:
        """The bridge uses mono G.711 A-law. Static PT 8 can omit rtpmap."""
        for pt in self.payload_types:
            codec = self.rtpmap.get(pt, "").lower()
            if (pt == 8 and not codec) or codec in ("pcma/8000", "pcma/8000/1"):
                return pt
        return None

    @property
    def answer_direction(self) -> str:
        """Direction from our side of the remote offer."""
        if self.direction == "sendonly":
            return "recvonly"
        if self.direction == "recvonly":
            return "sendonly"
        return self.direction or "sendrecv"


@dataclass
class ParsedSdp:
    session_ip: str = ""
    medias: list[MediaDescription] = field(default_factory=list)
    crypto_attribute_count: int = 0


_CRYPTO_ATTRIBUTE_RE = re.compile(
    r"^a=crypto:(\d+)\s+(\S+)\s+inline:([^\s]+)(?:\s+(.*))?$"
)


def parse_sdp(
    body: bytes | str, *, custom_media_crypto: bool = False
) -> ParsedSdp:
    text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
    sdp = ParsedSdp()
    current: MediaDescription | None = None
    session_direction = ""
    for line in text.splitlines():
        if line.startswith("c="):
            connection = line[2:].split()
            # A media-level connection overrides the session even when our
            # IPv4 sockets cannot use the advertised address family.
            ip = (
                connection[2]
                if len(connection) == 3 and connection[:2] == ["IN", "IP4"]
                else ""
            )
            if current is None:
                sdp.session_ip = ip
            else:
                current.connection_ip = ip
        elif line.startswith("m="):
            parts = line[2:].split()
            if len(parts) < 4:
                continue
            current = MediaDescription(
                media=parts[0],
                port=int(parts[1]),
                proto=parts[2],
                payload_types=[int(p) for p in parts[3:] if p.isdigit()],
                connection_ip=sdp.session_ip,
                direction=session_direction,
            )
            sdp.medias.append(current)
        elif current is not None and line.startswith("a=rtpmap:"):
            rest = line[len("a=rtpmap:"):]
            try:
                pt_str, enc = rest.split(" ", 1)
                current.rtpmap[int(pt_str)] = enc.strip()
            except ValueError:
                continue
        elif current is not None and line.startswith("a=fmtp:"):
            rest = line[len("a=fmtp:"):]
            try:
                pt_str, params = rest.split(" ", 1)
                current.fmtp[int(pt_str)] = params.strip()
            except ValueError:
                continue
        elif current is not None and line.startswith("a=rtcp:"):
            parts = line[len("a=rtcp:"):].strip().split()
            try:
                rtcp_port = int(parts[0])
            except (IndexError, ValueError):
                continue
            if not 1 <= rtcp_port <= 65535:
                continue
            current.rtcp_port = rtcp_port
            if (
                len(parts) >= 4
                and parts[1].upper() == "IN"
                and parts[2].upper() == "IP4"
            ):
                current.rtcp_ip = parts[3]
        elif current is not None and line.rstrip() == "a=rtcp-mux":
            current.rtcp_mux = True
        elif current is not None and line.startswith("a=abb_encrypt:"):
            current.abb_encrypt = (
                line[len("a=abb_encrypt:"):].strip() == "1"
            )
        elif current is not None and line.startswith("a=abb_encrypt_key:"):
            current.abb_encrypt_key = line[
                len("a=abb_encrypt_key:"):
            ].strip().encode("utf-8")
        elif current is not None and line.startswith("a=crypto:"):
            current.crypto_attribute_count += 1
            sdp.crypto_attribute_count += 1
            if not custom_media_crypto:
                continue
            if current.crypto_attribute_count > 1:
                raise ValueError("multiple SDP crypto attributes for one media")
            if "\x00" in line:
                raise ValueError("invalid SDP crypto attribute")
            match = _CRYPTO_ATTRIBUTE_RE.fullmatch(line.rstrip())
            if match is None:
                raise ValueError("invalid SDP crypto attribute")
            tag = int(match.group(1))
            suite = match.group(2)
            encoded_key = match.group(3).split("|", 1)[0]
            try:
                decoded_key = base64.b64decode(encoded_key, validate=True)
            except (binascii.Error, ValueError) as err:
                raise ValueError("invalid SDP crypto key encoding") from err
            if base64.b64encode(decoded_key).decode("ascii") != encoded_key:
                raise ValueError("invalid SDP crypto key encoding")
            if len(decoded_key) not in (16, 24, 32) or b"\x00" in decoded_key:
                raise ValueError("invalid SDP crypto key")
            current.crypto_tag = tag
            current.crypto_suite = suite
            current.crypto_inline_key = decoded_key
            current.crypto_params = (match.group(4) or "").strip()
            current.crypto_b64_length = len(encoded_key)
            current.crypto_key_printable = all(
                0x20 <= byte < 0x7F for byte in decoded_key
            )
            current.crypto_has_session_params = bool(current.crypto_params)
            if tag != 1:
                continue
            if current.proto.upper() in ("RTP/AVP", "RTP/AVPF"):
                current.abb_encrypt = True
                current.abb_encrypt_key = decoded_key
        elif line.startswith("a=") and line[2:].rstrip() in (
            "sendrecv", "sendonly", "recvonly", "inactive"
        ):
            if current is None:
                session_direction = line[2:].rstrip()
            else:
                current.direction = line[2:].rstrip()
    return sdp


@dataclass
class Door:
    name: str
    address: str = field(repr=False)
    station_id: str = ""
    local_id: str = field(default="", repr=False)
    exact_target: bool = False


def _quote_display_name(value: str) -> str:
    """Return a SIP quoted-string safe for use as a display name."""
    sanitized = "".join(
        char if ord(char) >= 0x20 and ord(char) != 0x7F else " "
        for char in value
    ).strip()
    escaped = sanitized.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"' if escaped else ""


def _door_sip_target(door: Door) -> tuple[str, str]:
    """Return the request URI and To value for a door.

    App-managed ACL addresses are complete Linphone targets and must be used
    verbatim.  Legacy web-admin entries retain the historical ``user=phone``
    URI parameter.
    """
    if door.exact_target:
        request_uri = door.address
        display_name = _quote_display_name(door.local_id) if door.local_id else ""
        to_header = (
            f"{display_name} <{request_uri}>" if display_name else f"<{request_uri}>"
        )
        return request_uri, to_header

    request_uri = (
        door.address
        if ";user=phone" in door.address
        else door.address + ";user=phone"
    )
    return request_uri, f"<{request_uri}>"


@dataclass
class CallTarget:
    door: Door
    call_id: str
    created_at: float


@dataclass(frozen=True)
class MediaEncryptionKeys:
    """Local per-media keys advertised for the remote RTP receive direction."""

    audio: bytes = field(repr=False)
    video: bytes = field(repr=False)


def generate_media_encryption_keys() -> MediaEncryptionKeys:
    """Generate independent printable AES-128 keys for one SIP dialog."""

    def _key() -> bytes:
        return "".join(
            secrets.choice(_CUSTOM_CRYPTO_KEY_ALPHABET) for _ in range(16)
        ).encode("ascii")

    audio = _key()
    video = _key()
    while video == audio:
        video = _key()
    return MediaEncryptionKeys(audio=audio, video=video)


def _custom_crypto_attribute(key: bytes) -> str:
    """Build an app-managed SDP crypto attribute."""
    if len(key) != 16 or not all(0x20 <= byte < 0x7F for byte in key):
        raise ValueError("invalid local media encryption key")
    return (
        f"a=crypto:1 {_CUSTOM_CRYPTO_SUITE} inline:"
        + base64.b64encode(key).decode("ascii")
    )


# After the gateway ends or refuses a call it keeps refusing new ones for
# several seconds (observed for ~10 s after a door release). Stream clients
# reconnect immediately, so every retry inside that window would be another
# INVITE. The hold-off doubles while INVITEs keep being refused and restarts
# once one is answered.
DIAL_HOLDOFF_INITIAL = 3.0
DIAL_HOLDOFF_MAX = 15.0


class GatewayBusyError(RuntimeError):
    """A dial was withheld: the gateway ended or refused a call, or a ring
    frame may not dial."""


@dataclass
class CallState:
    door: Door
    call_id: str
    local_tag: str
    remote_tag: str
    invite_cseq: int
    request_uri: str
    remote_contact: str
    audio_local_port: int
    video_local_port: int
    answer: ParsedSdp
    local_send_keys: MediaEncryptionKeys | None = field(default=None, repr=False)
    record_routes: tuple[str, ...] = field(default=(), repr=False)

    def dialog_request(self) -> tuple[str, list[str]]:
        return dialog_request(self.remote_contact or self.request_uri, self.record_routes)


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if hasattr(ssl, "TLSVersion"):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", category=DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return ctx


def _build_offer_sdp(
    media_ip: str,
    audio_port: int,
    video_port: int,
    user: str,
    local_send_keys: MediaEncryptionKeys | None = None,
) -> str:
    """Build a Linphone-like audio+video SDP offer."""
    sid = int(time.time() * 1000)
    return "\r\n".join(
        [
            "v=0",
            f"o={user} {sid} {sid} IN IP4 {media_ip}",
            "s=Talk",
            f"c=IN IP4 {media_ip}",
            "b=AS:380",
            "t=0 0",
            f"m=audio {audio_port} RTP/AVPF 8 101",
            "a=rtpmap:8 PCMA/8000",
            "a=rtpmap:101 telephone-event/8000",
            "a=fmtp:101 0-16",
            "a=rtcp-fb:* trr-int 1000",
            "a=rtcp-fb:* ccm tmmbr",
            *(
                [_custom_crypto_attribute(local_send_keys.audio)]
                if local_send_keys is not None
                else []
            ),
            f"m=video {video_port} RTP/AVPF 96 97",
            "a=rtpmap:96 H264/90000",
            "a=fmtp:96 profile-level-id=42801F",
            "a=rtcp-fb:96 nack pli",
            "a=rtcp-fb:96 ccm fir",
            "a=rtcp-fb:96 ccm tmmbr",
            "a=rtpmap:97 VP8/90000",
            "a=rtcp-fb:97 nack pli",
            "a=rtcp-fb:97 ccm fir",
            "a=rtcp-fb:97 ccm tmmbr",
            *(
                [_custom_crypto_attribute(local_send_keys.video)]
                if local_send_keys is not None
                else []
            ),
            "",
        ]
    )


class IntercomDialer:
    """Single-connection async SIP dialer for the outgoing surveillance path."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        domain: str,
        port: int = 5061,
        on_camera_count: Callable[[Door, int, str], None] | None = None,
        custom_media_crypto: bool = False,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.domain = domain
        self.port = port
        self._on_camera_count = on_camera_count
        self._custom_media_crypto = custom_media_crypto

        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._local_ip: str = ""
        self._local_port: int = 0
        self._media_ip: str = ""
        self._cseq: int = 0
        self._call: CallState | None = None
        self._pending_camera_count_target: CallTarget | None = None
        self._registered = False
        self._reader_task: asyncio.Task | None = None
        self._inbound_queue: asyncio.Queue[SipFrame | None] = asyncio.Queue()
        self._call_end_waiters: dict[str, list[asyncio.Future[str]]] = {}
        self._ended_call_reasons: dict[str, str] = {}
        self._dial_holdoff = 0.0
        self._dial_not_before = 0.0
        self._lock = asyncio.Lock()

    @property
    def media_ip(self) -> str:
        return self._media_ip or self._local_ip

    @property
    def in_call(self) -> bool:
        return self._call is not None

    @property
    def active_call(self) -> CallState | None:
        """Return the current established surveillance call, if any."""
        return self._call

    def in_call_with(self, station_id: str) -> bool:
        """Return whether the established call is with ``station_id``."""
        call = self._call
        return (
            call is not None
            and bool(station_id)
            and call.door.station_id == station_id
        )

    @property
    def camera_count_target(self) -> CallState | CallTarget | None:
        """Return the call target that should receive a camera-count notice.

        ABB can send `c:N` before the INVITE reaches 200 OK, so `_call` may
        not exist yet.  During that short window, use the pending INVITE target.
        """
        if self._call is not None:
            return self._call
        target = self._pending_camera_count_target
        if target is None:
            return None
        if time.monotonic() - target.created_at > 30:
            self._pending_camera_count_target = None
            return None
        return target

    def _connection_is_usable_locked(self) -> bool:
        if self._writer is None or not self._registered:
            return False
        if self._writer.is_closing():
            return False
        if self._reader_task is None or self._reader_task.done():
            return False
        return True

    async def _reset_connection_locked(self) -> None:
        writer = self._writer
        reader_task = self._reader_task
        active_call_id = self._call.call_id if self._call is not None else ""
        self._reader = None
        self._writer = None
        self._reader_task = None
        self._registered = False
        if active_call_id:
            self._finish_call(active_call_id, "connection_reset")
        else:
            self._call = None
            self._pending_camera_count_target = None
        while True:
            try:
                self._inbound_queue.get_nowait()
            except asyncio.QueueEmpty:
                break
        if reader_task is not None:
            reader_task.cancel()
        if writer is not None:
            try:
                writer.close()
                async with asyncio.timeout(2):
                    await writer.wait_closed()
            except OSError as err:
                _LOGGER.debug("SIP socket close failed: %s", err)
        if reader_task is not None:
            try:
                await reader_task
            except asyncio.CancelledError:
                pass

    async def _connect_locked(self) -> None:
        async with asyncio.timeout(10):
            reader, writer = await asyncio.open_connection(
                self.host, self.port, ssl=_ssl_context()
            )
        self._reader = reader
        self._writer = writer
        sock = writer.get_extra_info("socket")
        self._local_ip, self._local_port = sock.getsockname()[:2]

        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect((self.host, 9))
            self._media_ip = probe.getsockname()[0]
        except OSError:
            self._media_ip = self._local_ip
        finally:
            probe.close()

        self._cseq = 1
        self._reader_task = asyncio.create_task(
            self._reader_loop(), name="abb_welcome_dialer_reader"
        )
        try:
            await self._register(DEFAULT_REGISTER_EXPIRES)
            if self._reader_task.done():
                raise ConnectionError("SIP connection closed during registration")
            self._registered = True
        except BaseException:
            await self._reset_connection_locked()
            raise

    async def close(self) -> None:
        async with self._lock:
            if self._call is not None:
                try:
                    await self._hangup_locked()
                except Exception as err:  # noqa: BLE001
                    _LOGGER.debug("hangup during close failed: %s", err)
            if self._writer is not None and self._registered:
                try:
                    await asyncio.wait_for(self._register(0), timeout=2.0)
                except Exception:  # noqa: BLE001
                    pass
            await self._reset_connection_locked()

    async def wait_call_end(self, call_id: str) -> str:
        """Wait until the active outbound dialog with ``call_id`` ends."""
        call_id = str(call_id or "").strip()
        if not call_id:
            return "unknown"
        reason = self._ended_call_reasons.get(call_id)
        if reason:
            return reason
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[str] = loop.create_future()
        self._call_end_waiters.setdefault(call_id, []).append(fut)
        try:
            return await fut
        finally:
            waiters = self._call_end_waiters.get(call_id)
            if waiters is not None and fut in waiters:
                waiters.remove(fut)
                if not waiters:
                    self._call_end_waiters.pop(call_id, None)

    def _finish_call(self, call_id: str, reason: str) -> None:
        call_id = str(call_id or "").strip()
        if not call_id:
            return
        if self._call is not None and self._call.call_id == call_id:
            if reason == "remote_bye":
                self._hold_off_dialing()
            self._call = None
        if (
            self._pending_camera_count_target is not None
            and self._pending_camera_count_target.call_id == call_id
        ):
            self._pending_camera_count_target = None
        self._ended_call_reasons[call_id] = reason
        while len(self._ended_call_reasons) > 32:
            self._ended_call_reasons.pop(next(iter(self._ended_call_reasons)))
        for fut in self._call_end_waiters.pop(call_id, []):
            if not fut.done():
                fut.set_result(reason)

    def _hold_off_dialing(self) -> None:
        """Delay the next dial after the gateway ended or refused a call."""
        self._dial_holdoff = min(
            self._dial_holdoff * 2 or DIAL_HOLDOFF_INITIAL, DIAL_HOLDOFF_MAX
        )
        self._dial_not_before = time.monotonic() + self._dial_holdoff
        _LOGGER.info(
            "[abb] dialer: holding off new calls for %.0fs after the gateway "
            "ended or refused a call",
            self._dial_holdoff,
        )

    async def _reader_loop(self) -> None:
        reader = self._reader
        assert reader is not None
        try:
            while True:
                frame = await _read_frame(reader)
                if not frame.is_response:
                    if frame.method in ("OPTIONS", "NOTIFY", "MESSAGE"):
                        if frame.method == "MESSAGE":
                            body = frame.body.decode("utf-8", errors="replace")
                            _LOGGER.info(
                                "[abb] dialer: inbound SIP MESSAGE call_id=%s "
                                "cseq=%s from=%s to=%s body=%r",
                                frame.header("Call-ID"),
                                frame.header("CSeq"),
                                frame.header("From"),
                                frame.header("To"),
                                body[:200],
                            )
                            self._handle_camera_count_message(frame, body)
                        await self._send_response(frame, 200, "OK")
                        continue
                    if frame.method == "BYE":
                        _LOGGER.info(
                            "[abb] dialer: inbound BYE call_id=%s cseq=%s "
                            "from=%s to=%s",
                            frame.header("Call-ID"),
                            frame.header("CSeq"),
                            frame.header("From"),
                            frame.header("To"),
                        )
                        await self._send_response(frame, 200, "OK")
                        self._finish_call(frame.header("Call-ID"), "remote_bye")
                        continue
                elif frame.is_response:
                    cseq = frame.header("CSeq")
                    if cseq.upper().endswith((" INVITE", " BYE")):
                        _LOGGER.info(
                            "[abb] dialer: inbound SIP response %s cseq=%s "
                            "call_id=%s contact=%s to=%s",
                            frame.start_line,
                            cseq,
                            frame.header("Call-ID"),
                            frame.header("Contact"),
                            frame.header("To"),
                        )
                    elif _LOGGER.isEnabledFor(logging.DEBUG):
                        _LOGGER.debug(
                            "[abb] dialer: inbound SIP response %s cseq=%s call_id=%s",
                            frame.start_line,
                            cseq,
                            frame.header("Call-ID"),
                        )
                    self._inbound_queue.put_nowait(frame)
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
            return
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("dialer reader exited: %s", err)
        finally:
            if self._reader is reader:
                # EOF can arrive without a BYE, including while a request is
                # waiting for a reply. Release both the media and the waiter.
                self._registered = False
                if self._call is not None:
                    self._finish_call(self._call.call_id, "connection_lost")
                self._inbound_queue.put_nowait(None)

    def _handle_camera_count_message(self, frame: SipFrame, body: str) -> None:
        match = _CAMERA_COUNT_RE.search(body.strip())
        if match is None:
            return
        callback = self._on_camera_count
        call = self._call
        if callback is None or call is None:
            return
        if frame.header("Call-ID") != call.call_id:
            _LOGGER.info(
                "[abb] dialer: ignoring camera count MESSAGE for non-active "
                "call call_id=%s active_call_id=%s body=%r",
                frame.header("Call-ID"), call.call_id, body[:200],
            )
            return
        count = int(match.group(1))
        _LOGGER.info(
            "[abb] dialer: detected camera count=%d for door=%s call_id=%s "
            "from MESSAGE body=%r",
            count, call.door.name, call.call_id, body[:200],
        )
        try:
            callback(call.door, count, body)
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("[abb] dialer: camera count callback failed: %s", err)

    async def _await_response(
        self, call_id: str, cseq: int, method: str, *, timeout: float,
        on_provisional: Callable[[], None] | None = None,
    ) -> SipFrame:
        """One deadline for the transaction, including all provisional replies."""
        async with asyncio.timeout(timeout):
            while True:
                frame = await self._inbound_queue.get()
                if frame is None:
                    raise ConnectionError("SIP connection closed while awaiting response")
                if (
                    not frame.is_response
                    or frame.header("Call-ID") != call_id
                    or frame.header("CSeq").split() != [str(cseq), method]
                ):
                    continue
                if (frame.status_code or 0) >= 200:
                    return frame
                if on_provisional is not None:
                    on_provisional()

    async def _send_request(
        self, method: str, uri: str, headers: list[str], body: str = ""
    ) -> None:
        writer = self._writer
        assert writer is not None
        body_bytes = body.encode("utf-8")
        cseq = _header_from_lines(headers, "CSeq")
        call_id = _header_from_lines(headers, "Call-ID")
        if method == "MESSAGE":
            _LOGGER.info(
                "[abb] dialer: outbound SIP MESSAGE target=%s call_id=%s "
                "cseq=%s body=%r",
                uri, call_id, cseq, body,
            )
        elif method in ("INVITE", "ACK", "BYE"):
            _LOGGER.info(
                "[abb] dialer: outbound SIP %s target=%s call_id=%s cseq=%s "
                "content_length=%d",
                method, uri, call_id, cseq, len(body_bytes),
            )
        else:
            _LOGGER.debug(
                "[abb] dialer: outbound SIP %s target=%s call_id=%s cseq=%s "
                "content_length=%d",
                method, uri, call_id, cseq, len(body_bytes),
            )
        lines = [
            f"{method} {uri} SIP/2.0",
            *headers,
            f"Content-Length: {len(body_bytes)}",
            "",
            body,
        ]
        try:
            writer.write("\r\n".join(lines).encode("utf-8"))
            await writer.drain()
        except ConnectionError:
            await self._reset_connection_locked()
            raise

    async def _send_response(self, frame: SipFrame, code: int, reason: str) -> None:
        assert self._writer is not None
        lines = [f"SIP/2.0 {code} {reason}"]
        for via in frame.all_headers("Via"):
            lines.append(f"Via: {via}")
        for name in ("From", "To", "Call-ID", "CSeq"):
            v = frame.header(name)
            lines.append(f"{name}: {v}")
        lines.append(f"User-Agent: {USER_AGENT}")
        lines.append("Content-Length: 0")
        lines.append("")
        lines.append("")
        self._writer.write("\r\n".join(lines).encode("utf-8"))
        await self._writer.drain()

    async def _register(self, expires: int) -> None:
        tparam = ";transport=tls"
        reg_uri = f"sip:{self.domain}{tparam}"
        from_tag = uuid.uuid4().hex[:8]
        call_id = uuid.uuid4().hex[:16] + "@" + self.domain
        contact = (
            f"<sip:{self.username}@{self._local_ip}:{self._local_port};transport=tls>"
        )
        branch = "z9hG4bK-" + uuid.uuid4().hex[:12]

        cseq = self._cseq
        headers = [
            f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch={branch};rport",
            "Max-Forwards: 70",
            f"From: <sip:{self.username}@{self.domain}{tparam}>;tag={from_tag}",
            f"To: <sip:{self.username}@{self.domain}{tparam}>",
            f"Call-ID: {call_id}",
            f"CSeq: {cseq} REGISTER",
            f"Contact: {contact}",
            f"Expires: {expires}",
            f"User-Agent: {USER_AGENT}",
        ]
        await self._send_request("REGISTER", reg_uri, headers)
        frame = await self._await_response(call_id, cseq, "REGISTER", timeout=10.0)
        if frame.status_code in (401, 407):
            auth = digest_authorization(
                self.username, self.password, "REGISTER", reg_uri, frame.status_code, frame.headers
            )
            self._cseq += 1
            cseq = self._cseq
            new_branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
            headers[0] = f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch={new_branch};rport"
            headers[5] = f"CSeq: {cseq} REGISTER"
            headers.append(auth)
            await self._send_request("REGISTER", reg_uri, headers)
            frame = await self._await_response(call_id, cseq, "REGISTER", timeout=10.0)
        if frame.status_code != 200:
            raise RuntimeError(f"REGISTER failed: {frame.start_line}")
        self._cseq += 1

    async def dial(self, door: Door, *, audio_port: int, video_port: int) -> CallState:
        async with self._lock:
            # A queued viewer must see the previous viewer's refusal. Keep
            # the lock through reconnect so we only reset our own connection.
            remaining = self._dial_not_before - time.monotonic()
            if remaining > 0:
                raise GatewayBusyError(
                    f"gateway just ended or refused a call; retry in {remaining:.0f}s"
                )
            for attempt in range(2):
                try:
                    if not self._connection_is_usable_locked():
                        await self._reset_connection_locked()
                        await self._connect_locked()
                    # The previous viewer may still be in its grace period.
                    # Its later close is scoped to the old call ID.
                    if self._call is not None:
                        _LOGGER.info(
                            "[abb] dialer: replacing active call %s with new dial to %s",
                            self._call.call_id, door.name,
                        )
                        await self._hangup_locked()
                    return await self._dial_locked(door, audio_port, video_port)
                except ConnectionError as err:
                    await self._reset_connection_locked()
                    if attempt:
                        raise
                    _LOGGER.info(
                        "[abb] dialer: SIP connection lost while dialing %s; reconnecting once (%s)",
                        door.name, err,
                    )
                finally:
                    self._pending_camera_count_target = None
        raise RuntimeError("unreachable dial retry state")

    async def _dial_locked(
        self, door: Door, audio_port: int, video_port: int
    ) -> CallState:
        request_uri, to_header = _door_sip_target(door)
        local_tag = uuid.uuid4().hex[:8]
        call_id = uuid.uuid4().hex[:16] + "@" + self.domain
        invite_branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
        from_header = f"<sip:{self.username}@{self.domain};transport=tls>"
        local_contact = f"<sip:{self.username}@{self._local_ip}:{self._local_port};transport=tls>"
        self._pending_camera_count_target = CallTarget(
            door=door, call_id=call_id, created_at=time.monotonic()
        )

        local_send_keys = (
            generate_media_encryption_keys() if self._custom_media_crypto else None
        )
        sdp = _build_offer_sdp(
            self.media_ip,
            audio_port,
            video_port,
            self.username,
            local_send_keys,
        )
        _LOGGER.debug("[abb] outbound SDP offer: %s", sdp_for_log(sdp))
        invite_cseq = self._cseq
        headers = [
            f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch={invite_branch};rport",
            "Max-Forwards: 70",
            f"From: {from_header};tag={local_tag}",
            f"To: {to_header}",
            f"Call-ID: {call_id}",
            f"CSeq: {invite_cseq} INVITE",
            f"Contact: {local_contact}",
            f"User-Agent: {USER_AGENT}",
            "Allow: INVITE, ACK, CANCEL, OPTIONS, MESSAGE, INFO, REFER, BYE, NOTIFY, PRACK, UPDATE, SUBSCRIBE",
            "Supported: replaces, outbound",
            "Content-Type: application/sdp",
        ]
        provisional = False

        def received_provisional() -> None:
            nonlocal provisional
            provisional = True

        for attempt in range(2):
            provisional = False
            invite_cseq = self._cseq
            self._cseq += 1
            await self._send_request("INVITE", request_uri, headers, sdp)
            try:
                frame = await self._await_response(
                    call_id, invite_cseq, "INVITE", timeout=INVITE_TIMEOUT,
                    on_provisional=received_provisional,
                )
            except (TimeoutError, asyncio.CancelledError):
                # RFC 3261 §9: only cancel after a provisional response.
                if provisional:
                    await self._cancel_invite(request_uri, headers, call_id, invite_cseq)
                self._hold_off_dialing()
                raise

            remote_tag, remote_contact = await self._ack_invite(request_uri, headers, frame)
            if frame.status_code < 300:
                break
            if attempt or frame.status_code not in (401, 407):
                self._hold_off_dialing()
                raise RuntimeError(f"INVITE rejected: {frame.start_line}")

            auth = digest_authorization(
                self.username, self.password, "INVITE", request_uri, frame.status_code, frame.headers
            )
            new_branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
            headers[0] = f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch={new_branch};rport"
            headers[5] = f"CSeq: {self._cseq} INVITE"
            headers.append(auth)

        # A single TCP read can contain the final answer followed by a BYE
        # or EOF. The reader may already have processed both before we resume.
        if not self._registered or call_id in self._ended_call_reasons:
            self._hold_off_dialing()
            raise GatewayBusyError("gateway ended the call during setup")
        _LOGGER.debug("[abb] outbound SDP answer: %s", sdp_for_log(frame.body))
        try:
            answer = parse_sdp(
                frame.body, custom_media_crypto=self._custom_media_crypto
            )
            audio_key_bytes = next(
                (
                    len(media.crypto_inline_key)
                    for media in answer.medias
                    if media.media == "audio" and media.abb_encrypt
                ),
                0,
            )
            video_key_bytes = next(
                (
                    len(media.crypto_inline_key)
                    for media in answer.medias
                    if media.media == "video" and media.abb_encrypt
                ),
                0,
            )
            _LOGGER.info(
                "[abb] dialer: SDP encryption metadata media_count=%d "
                "crypto_attrs=%d crypto_parsed_media=%d crypto_activated_media=%d "
                "audio_key_bytes=%d video_key_bytes=%d custom_crypto=%s",
                len(answer.medias),
                answer.crypto_attribute_count,
                sum(1 for media in answer.medias if media.crypto_tag is not None),
                sum(1 for media in answer.medias if media.abb_encrypt),
                audio_key_bytes,
                video_key_bytes,
                self._custom_media_crypto,
            )
            for media in answer.medias:
                if media.crypto_attribute_count == 0:
                    continue
                _LOGGER.info(
                    "[abb] dialer: SDP crypto descriptor media_kind=%s "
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
            self._call = CallState(
                door=door,
                call_id=call_id,
                local_tag=local_tag,
                remote_tag=remote_tag,
                invite_cseq=invite_cseq,
                request_uri=request_uri,
                remote_contact=remote_contact,
                audio_local_port=audio_port,
                video_local_port=video_port,
                answer=answer,
                local_send_keys=local_send_keys,
                record_routes=tuple(frame.all_headers("Record-Route")),
            )
            self._dial_holdoff = 0.0
            return self._call
        except Exception as err:
            _LOGGER.error("post-2xx setup failed (%s); sending best-effort BYE", err)
            await self._best_effort_bye(remote_contact or request_uri, headers, frame)
            raise

    async def _ack_invite(
        self, uri: str, invite: list[str], response: SipFrame
    ) -> tuple[str, str]:
        to = response.header("To")
        headers = invite_followup_headers(
            invite, "ACK", response_to=to, accepted=response.status_code < 300
        )
        if response.status_code >= 300:
            await self._send_request("ACK", uri, headers)
            return "", ""

        # A 2xx ACK is a new transaction. The gateway opens the audio leg
        # only when that ACK targets the remote Contact.
        contact = response.header("Contact")
        match = re.search(r"<([^>]+)>", contact)
        contact = match.group(1) if match else contact
        tag = re.search(r"tag=([^;>]+)", to)
        target, routes = dialog_request(contact or uri, response.all_headers("Record-Route"))
        await self._send_request("ACK", target, headers + routes)
        return tag.group(1) if tag else "", contact

    async def _cancel_invite(
        self, uri: str, invite: list[str], call_id: str, cseq: int
    ) -> None:
        try:
            async with asyncio.timeout(INVITE_CLEANUP_TIMEOUT):
                await self._send_request("CANCEL", uri, invite_followup_headers(invite, "CANCEL"))
                # The 200 for CANCEL only acknowledges the cancellation request.
                # A concurrent answer still creates a dialog we must hang up.
                final = await self._await_response(
                    call_id, cseq, "INVITE", timeout=INVITE_CLEANUP_TIMEOUT
                )
                _, contact = await self._ack_invite(uri, invite, final)
                if final.status_code < 300:
                    await self._best_effort_bye(contact or uri, invite, final)
        except OSError as err:
            _LOGGER.warning("[abb] dialer: INVITE cancellation failed: %s", err)

    async def _best_effort_bye(
        self, target: str, invite: list[str], response: SipFrame
    ) -> None:
        if self._writer is None:
            return
        branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
        call_id = response.header("Call-ID")
        target, routes = dialog_request(target, response.all_headers("Record-Route"))
        cseq = self._cseq
        self._cseq += 1
        headers = [
            f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch={branch};rport",
            "Max-Forwards: 70",
            f"From: {_header_from_lines(invite, 'From')}",
            f"To: {response.header('To')}",
            f"Call-ID: {call_id}",
            f"CSeq: {cseq} BYE",
            f"Contact: {_header_from_lines(invite, 'Contact')}",
            f"User-Agent: {USER_AGENT}",
            *routes,
        ]
        try:
            await self._send_request("BYE", target, headers)
            await self._await_response(call_id, cseq, "BYE", timeout=INVITE_CLEANUP_TIMEOUT)
        except OSError as err:
            _LOGGER.debug("best-effort BYE failed: %s", err)

    async def hangup(self, *, call_id: str | None = None) -> None:
        """Hang up the active call.

        ``call_id`` lets a caller scope the hangup to a specific call
        — useful when the dialer has been "replaced" by a newer dial:
        the previous session can pass its known call_id, and we'll
        skip the BYE if the active call is somebody else's.
        """
        async with self._lock:
            if (
                call_id is not None
                and self._call is not None
                and self._call.call_id != call_id
            ):
                _LOGGER.debug(
                    "[abb] dialer: hangup(call_id=%s) skipped — active call is %s",
                    call_id, self._call.call_id,
                )
                return
            await self._hangup_locked()

    async def _hangup_locked(self) -> None:
        if self._call is None or self._writer is None:
            return
        call = self._call
        bye_branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
        target, routes = call.dialog_request()
        to_value = (
            f"<{call.request_uri}>;tag={call.remote_tag}"
            if call.remote_tag
            else f"<{call.request_uri}>"
        )
        headers = [
            f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch={bye_branch};rport",
            "Max-Forwards: 70",
            f"From: <sip:{self.username}@{self.domain};transport=tls>;tag={call.local_tag}",
            f"To: {to_value}",
            f"Call-ID: {call.call_id}",
            f"CSeq: {self._cseq} BYE",
            *routes,
            f"Contact: <sip:{self.username}@{self._local_ip}:{self._local_port};transport=tls>",
            f"User-Agent: {USER_AGENT}",
        ]
        cseq = self._cseq
        self._cseq += 1
        try:
            await self._send_request("BYE", target, headers)
            await self._await_response(call.call_id, cseq, "BYE", timeout=5.0)
        except TimeoutError:
            _LOGGER.debug("[abb] dialer: no BYE response within 5s")
        finally:
            if self._call is call:
                self._finish_call(call.call_id, "local_bye")

    async def send_active_message(
        self, body: str, *, call_id: str, timeout: float = 5.0
    ) -> SipFrame:
        """Send a camera command only within the surveillance dialog that requested it."""
        async with self._lock:
            if self._call is None or self._call.call_id != call_id:
                raise GatewayBusyError("camera selection lost its surveillance call")
            if self._writer is None or self._writer.is_closing():
                _LOGGER.warning(
                    "[abb] dialer: cannot send SIP MESSAGE body=%r, SIP writer closed",
                    body,
                )
                raise ConnectionError("SIP connection is closed")

            call = self._call
            target, routes = call.dialog_request()
            branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
            cseq = self._cseq
            to_value = (
                f"<{call.request_uri}>;tag={call.remote_tag}"
                if call.remote_tag
                else f"<{call.request_uri}>"
            )
            headers = [
                f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch={branch};rport",
                "Max-Forwards: 70",
                f"From: <sip:{self.username}@{self.domain};transport=tls>;tag={call.local_tag}",
                f"To: {to_value}",
                f"Call-ID: {call.call_id}",
                f"CSeq: {cseq} MESSAGE",
                *routes,
                f"Contact: <sip:{self.username}@{self._local_ip}:{self._local_port};transport=tls>",
                f"User-Agent: {USER_AGENT}",
                "Content-Type: text/plain",
            ]

            await self._send_request("MESSAGE", target, headers, body)
            self._cseq += 1
            frame = await self._await_response(call_id, cseq, "MESSAGE", timeout=timeout)

            if frame.status_code in (401, 407):
                auth = digest_authorization(
                    self.username, self.password, "MESSAGE", target, frame.status_code, frame.headers
                )
                cseq = self._cseq
                new_branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
                headers[0] = (
                    f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};"
                    f"branch={new_branch};rport"
                )
                headers[5] = f"CSeq: {cseq} MESSAGE"
                headers.append(auth)
                _LOGGER.info(
                    "[abb] dialer: retrying SIP MESSAGE after status=%d cseq=%d",
                    frame.status_code, cseq,
                )
                await self._send_request("MESSAGE", target, headers, body)
                self._cseq += 1
                frame = await self._await_response(call_id, cseq, "MESSAGE", timeout=timeout)

            _LOGGER.info(
                "[abb] dialer: SIP MESSAGE response %s call_id=%s cseq=%s body=%r",
                frame.start_line,
                call.call_id,
                frame.header("CSeq"),
                body,
            )
            if frame.status_code is not None and frame.status_code >= 300:
                raise RuntimeError(f"MESSAGE rejected: {frame.start_line}")
            return frame

    async def send_active_info(
        self, station_id: str, body: str, *, timeout: float = 2.0
    ) -> bool | None:
        """Send a dtmf-relay INFO inside the established call with the station.

        Outdoor stations switch the relay on this INFO without answering it, so
        a missing response counts as sent.  Returns False on a rejection or a
        network error, and None when nothing was sent because the call with the
        station is gone.
        """
        async with self._lock:
            if not self.in_call_with(station_id):
                return None
            if self._writer is None or self._writer.is_closing():
                return None

            call = self._call
            target, routes = call.dialog_request()
            to_value = (
                f"<{call.request_uri}>;tag={call.remote_tag}"
                if call.remote_tag
                else f"<{call.request_uri}>"
            )

            async def _transaction(authorization: str = "") -> SipFrame | None:
                cseq = self._cseq
                headers = [
                    f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch=z9hG4bK-{uuid.uuid4().hex[:12]};rport",
                    "Max-Forwards: 70",
                    f"From: <sip:{self.username}@{self.domain};transport=tls>;tag={call.local_tag}",
                    f"To: {to_value}",
                    f"Call-ID: {call.call_id}",
                    f"CSeq: {cseq} INFO",
                    *routes,
                    f"Contact: <sip:{self.username}@{self._local_ip}:{self._local_port};transport=tls>",
                    f"User-Agent: {USER_AGENT}",
                    "Content-Type: application/dtmf-relay",
                    *([authorization] if authorization else []),
                ]
                await self._send_request("INFO", target, headers, body)
                self._cseq += 1
                try:
                    return await self._await_response(
                        call.call_id, cseq, "INFO", timeout=timeout
                    )
                except asyncio.TimeoutError:
                    return None

            try:
                frame = await _transaction()
                if frame is not None and frame.status_code in (401, 407):
                    auth = digest_authorization(
                        self.username, self.password, "INFO", target, frame.status_code, frame.headers
                    )
                    frame = await _transaction(auth)
            except SipChallengeError as err:
                _LOGGER.error("[abb] dialer: unlock INFO authentication failed: %s", err)
                return False
            except OSError as err:
                _LOGGER.error("[abb] dialer: unlock INFO network error: %s", err)
                return False

            if frame is None:
                _LOGGER.info(
                    "[abb] dialer: unlock INFO sent, no response within %.1fs "
                    "call_id=%s",
                    timeout, call.call_id,
                )
                return True
            if (frame.status_code or 0) >= 300:
                _LOGGER.error(
                    "[abb] dialer: unlock INFO rejected: %s call_id=%s",
                    frame.start_line, call.call_id,
                )
                return False
            _LOGGER.info(
                "[abb] dialer: unlock INFO accepted: %s call_id=%s",
                frame.start_line, call.call_id,
            )
            return True

    async def send_unlock_message(
        self, station_id: str, target_uri: str, body: str, *, timeout: float = 5.0
    ) -> bool | None:
        """Send an out-of-dialog unlock MESSAGE while our call is with the station.

        The gateway has one call slot, so unlocking over a second INVITE is
        refused with 486 while this call is up.  The MESSAGE is the one the
        INVITE route sends after its call is established, sent on the connection
        that holds the call.  Returns True only on a 200 final response, and
        None when nothing was sent because the call with the station is gone.
        """
        async with self._lock:
            if not self.in_call_with(station_id):
                _LOGGER.debug(
                    "[abb] dialer: cannot send unlock MESSAGE, no active call "
                    "with this station"
                )
                return None
            if self._writer is None or self._writer.is_closing():
                _LOGGER.debug(
                    "[abb] dialer: cannot send unlock MESSAGE, SIP writer closed"
                )
                return None

            call_id = f"{uuid.uuid4().hex[:16]}@{self.domain}"
            from_tag = uuid.uuid4().hex[:8]

            def _headers(cseq: int, authorization: str = "") -> list[str]:
                return [
                    f"Via: SIP/2.0/TLS {self._local_ip}:{self._local_port};branch=z9hG4bK-{uuid.uuid4().hex[:12]};rport",
                    "Max-Forwards: 70",
                    f"From: <sip:{self.username}@{self.domain};transport=tls>;tag={from_tag}",
                    f"To: <{target_uri}>",
                    f"Call-ID: {call_id}",
                    f"CSeq: {cseq} MESSAGE",
                    "Content-Type: text/plain",
                    f"User-Agent: {USER_AGENT}",
                    *([authorization] if authorization else []),
                ]

            try:
                await self._send_request("MESSAGE", target_uri, _headers(1), body)
                frame = await self._await_response(call_id, 1, "MESSAGE", timeout=timeout)
                if frame.status_code in (401, 407):
                    auth = digest_authorization(
                        self.username, self.password, "MESSAGE", target_uri,
                        frame.status_code, frame.headers,
                    )
                    await self._send_request("MESSAGE", target_uri, _headers(2, auth), body)
                    frame = await self._await_response(call_id, 2, "MESSAGE", timeout=timeout)
            except SipChallengeError as err:
                _LOGGER.error("[abb] dialer: unlock MESSAGE authentication failed: %s", err)
                return False
            except asyncio.TimeoutError:
                _LOGGER.warning(
                    "[abb] dialer: no unlock MESSAGE response within %.1fs "
                    "call_id=%s",
                    timeout, call_id,
                )
                return False
            except OSError as err:
                _LOGGER.error("[abb] dialer: unlock MESSAGE network error: %s", err)
                return False

            if frame.status_code != 200:
                _LOGGER.error(
                    "[abb] dialer: unlock MESSAGE rejected: %s call_id=%s",
                    frame.start_line, call_id,
                )
                return False
            _LOGGER.info(
                "[abb] dialer: unlock MESSAGE accepted: %s call_id=%s",
                frame.start_line, call_id,
            )
            return True
