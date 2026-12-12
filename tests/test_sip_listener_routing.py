"""SIP listener dialog-routing response tests."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import time
import types
from pathlib import Path

import pytest

_PKG_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "abb_welcome"


def _load(name: str) -> types.ModuleType:
    pkg = sys.modules.setdefault("abb_welcome", types.ModuleType("abb_welcome"))
    pkg.__path__ = [str(_PKG_DIR)]
    full = f"abb_welcome.{name}"
    if full not in sys.modules:
        spec = importlib.util.spec_from_file_location(full, _PKG_DIR / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[full] = module
        spec.loader.exec_module(module)
    return sys.modules[full]


sip_listener = _load("sip_listener")


class _Writer:
    def __init__(self) -> None:
        self.data = b""

    def write(self, data: bytes) -> None:
        self.data += data

    async def drain(self) -> None:
        return None


def _request(method: str = "INVITE"):
    headers = [
        ("Via", "SIP/2.0/TLS proxy.invalid;branch=first"),
        ("Record-Route", "<sip:first.invalid;lr>"),
        ("record-route", "<sip:second.invalid;lr>"),
        ("From", "<sip:door@example.invalid>;tag=remote"),
        ("To", "<sip:ha@example.invalid>"),
        ("Call-ID", "dialog-routing-test"),
        ("CSeq", f"1 {method}"),
    ]
    return sip_listener._SipFrame(
        start_line=f"{method} sip:ha@example.invalid SIP/2.0",
        headers=headers,
        body=b"",
        raw=b"",
    )


def _respond(frame, code: int, reason: str) -> str:
    listener = sip_listener.SipListener(
        "gateway.invalid", "ha", "secret", "example.invalid"
    )
    writer = _Writer()
    asyncio.run(listener._respond(writer, frame, code, reason))
    return writer.data.decode("utf-8")


@pytest.mark.parametrize(
    ("code", "reason"), ((200, "OK"), (183, "Session Progress"))
)
def test_dialog_forming_invite_response_copies_record_routes_in_wire_order(
    code: int, reason: str
) -> None:
    response = _respond(_request(), code, reason)

    first = "Record-Route: <sip:first.invalid;lr>"
    second = "Record-Route: <sip:second.invalid;lr>"
    assert response.count("Record-Route:") == 2
    assert response.index(first) < response.index(second)
    assert response.index("Via:") < response.index(first) < response.index("From:")


@pytest.mark.parametrize(
    ("frame", "code", "reason"),
    (
        (_request(), 100, "Trying"),
        (_request("OPTIONS"), 200, "OK"),
    ),
)
def test_record_routes_are_not_copied_outside_invite_dialog_responses(
    frame, code: int, reason: str
) -> None:
    assert "Record-Route:" not in _respond(frame, code, reason)


def test_answering_sends_early_media_then_200_in_one_dialog() -> None:
    sdp = (
        "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\n"
        "t=0 0\r\nm=audio 50690 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
        "m=video 50668 RTP/AVP 102\r\na=rtpmap:102 H264/90000\r\n"
    )
    frame = _request()
    frame.body = sdp.encode()
    frame._received_at = time.time()

    async def answer() -> str:
        listener = sip_listener.SipListener(
            "gateway.invalid", "ha", "secret", "example.invalid"
        )
        writer = _Writer()
        writer.is_closing = lambda: False
        listener._writer = writer
        listener._open_invites["dialog-routing-test"] = frame
        task = asyncio.ensure_future(
            listener.accept_pending_call(
                station_id="",
                media_ip="192.0.2.2",
                audio_port=40000,
                video_port=40002,
            )
        )
        await asyncio.sleep(0)
        listener._accepted_dialogs["dialog-routing-test"].ack_event.set()
        assert await task is not None
        return writer.data.decode("utf-8")

    wire = asyncio.run(answer())
    progress, ok = wire.split("SIP/2.0 200 OK")
    assert progress.startswith("SIP/2.0 183 Session Progress")
    to_tags = [
        line.split(";tag=")[1]
        for line in wire.splitlines()
        if line.startswith("To:")
    ]
    assert len(to_tags) == 2 and to_tags[0] == to_tags[1]
    for response in (progress, ok):
        assert "m=audio 40000 RTP/AVP 8" in response
        assert "m=video 40002 RTP/AVP 102" in response
        assert response.count("Record-Route:") == 2


def test_register_wait_dispatches_requests_and_matches_exact_response() -> None:
    listener = sip_listener.SipListener(
        "gateway.invalid", "ha", "secret", "example.invalid"
    )
    incoming = _request()
    frames = [
        incoming,
        sip_listener._SipFrame(
            start_line="SIP/2.0 200 OK",
            headers=[("Call-ID", "other"), ("CSeq", "7 REGISTER")],
            body=b"",
            raw=b"",
        ),
        sip_listener._SipFrame(
            start_line="SIP/2.0 180 Ringing",
            headers=[("Call-ID", "register"), ("CSeq", "7 REGISTER")],
            body=b"",
            raw=b"",
        ),
        sip_listener._SipFrame(
            start_line="SIP/2.0 200 OK",
            headers=[("Call-ID", "register"), ("CSeq", "7 REGISTER")],
            body=b"",
            raw=b"",
        ),
    ]
    dispatched = []

    async def read_frame(_reader):
        return frames.pop(0)

    async def dispatch(frame, _writer, _local_ip, _local_port):
        dispatched.append(frame)

    listener._read_frame = read_frame
    listener._dispatch = dispatch
    listener._emit_frame = lambda *_args: None

    async def run():
        return await listener._read_final_response(
            None,
            call_id="register",
            cseq_number=7,
            cseq_method="REGISTER",
            writer=_Writer(),
            local_ip="192.0.2.20",
            local_port=40000,
        )

    result = asyncio.run(run())

    assert dispatched == [incoming]
    assert result.status_code == 200
    assert sip_listener._header(result.headers, "Call-ID") == "register"
    assert sip_listener._header(result.headers, "CSeq") == "7 REGISTER"
    assert frames == []


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (sip_listener.RegisterRejectedError(403), ("register_rejected", 403)),
        (sip_listener.RegisterTimeoutError("late"), ("register_timeout", 0)),
        (asyncio.IncompleteReadError(b"SIP/2.0", 100), ("connection_closed", 7)),
        (ConnectionResetError(54, "reset"), ("connection_reset", 54)),
        (ConnectionRefusedError(61, "refused"), ("connection_refused", 61)),
        (TimeoutError(), ("connect_timeout", 0)),
        (OSError(65, "no route"), ("os_error", 65)),
        (ValueError("bad header"), ("unexpected", 0)),
    ],
)
def test_listener_errors_are_classified_without_their_text(error, expected) -> None:
    assert sip_listener._listener_error_label(error) == expected


def test_listener_error_log_keeps_the_label_and_code(caplog) -> None:
    listener = sip_listener.SipListener(
        "gateway.invalid", "ha", "secret", "example.invalid"
    )

    async def rejected():
        listener._stop_event.set()
        raise sip_listener.RegisterRejectedError(403)

    listener._connect_register_and_read = rejected
    with caplog.at_level("WARNING"):
        asyncio.run(listener._main_loop())

    assert "SIP listener error (register_rejected, code 403)" in caplog.text


def _register_listener(monkeypatch, read_frame):
    monkeypatch.setattr(sip_listener, "REGISTER_RESPONSE_TIMEOUT", 0.05)
    listener = sip_listener.SipListener(
        "gateway.invalid", "ha", "secret", "example.invalid"
    )
    listener._read_frame = read_frame
    listener._emit_frame = lambda *_args: None
    return listener


def _register(listener):
    return asyncio.run(
        listener._do_register(None, _Writer(), "192.0.2.20", 40000, 1, 600)
    )


def test_register_without_a_final_response_times_out(monkeypatch) -> None:
    async def silent(_reader):
        await asyncio.sleep(1)

    listener = _register_listener(monkeypatch, silent)

    with pytest.raises(sip_listener.RegisterTimeoutError):
        _register(listener)


def test_register_rejection_carries_the_status_code(monkeypatch) -> None:
    writer_calls = []

    async def forbidden(_reader):
        call_id = writer_calls[-1]
        return sip_listener._SipFrame(
            start_line="SIP/2.0 403 Forbidden",
            headers=[("Call-ID", call_id), ("CSeq", "1 REGISTER")],
            body=b"",
            raw=b"",
        )

    listener = _register_listener(monkeypatch, forbidden)

    async def send_request(_writer, _method, _uri, headers, _body):
        writer_calls.append(sip_listener._header(
            [tuple(h.split(": ", 1)) for h in headers], "Call-ID"
        ))

    listener._send_request = send_request

    with pytest.raises(sip_listener.RegisterRejectedError) as raised:
        _register(listener)
    assert raised.value.status_code == 403


class _Registrar(_Writer):
    """Local registrar that challenges removal of the listener's binding."""

    def __init__(self, reader):
        super().__init__()
        self.reader = reader
        self.expires = []
        self.closed = False
        self.proxy = False

    def get_extra_info(self, name):
        assert name == "sockname"
        return "192.0.2.2", 40000

    def write(self, data):
        super().write(data)
        if not data.startswith(b"REGISTER "):
            return
        headers = dict(line.split(": ", 1) for line in data.decode().split("\r\n")[1:] if line)
        self.expires.append(int(headers["Expires"]))
        auth_name = "Proxy-Authorization" if self.proxy else "Authorization"
        challenge = self.expires[-1] == 0 and auth_name not in headers
        status = "407 Proxy Authentication Required" if self.proxy else "401 Unauthorized"
        header = "Proxy-Authenticate" if self.proxy else "WWW-Authenticate"
        auth = f'{header}: Digest realm="gateway", nonce="test"\r\n' if challenge else ""
        if not challenge:
            status = "200 OK"
        reply = (
            f"SIP/2.0 {status}\r\nCall-ID: {headers['Call-ID']}\r\n"
            f"CSeq: {headers['CSeq']}\r\n{auth}Content-Length: 0\r\n\r\n"
        )
        asyncio.get_running_loop().call_soon(self.reader.feed_data, reply.encode())

    def close(self):
        self.closed = True
        self.reader.feed_eof()

    async def wait_closed(self):
        pass


async def _listening(monkeypatch, **kwargs):
    reading = asyncio.Event()

    class Reader(asyncio.StreamReader):
        async def readuntil(self, separator):
            if listener.state == "registered":
                reading.set()
            return await super().readuntil(separator)

    reader = Reader()
    writer = _Registrar(reader)

    async def connect(*_args, **_kwargs):
        return reader, writer

    monkeypatch.setattr(sip_listener.asyncio, "open_connection", connect)
    listener = sip_listener.SipListener(
        "gateway.invalid", "ha", "synthetic", "example.invalid", transport="tcp", **kwargs
    )
    listener.start()
    await asyncio.wait_for(reading.wait(), 1)
    return listener, reader, writer


@pytest.mark.parametrize("proxy", [False, True])
def test_stopping_an_idle_listener_completes_challenged_deregistration(monkeypatch, proxy):
    async def scenario():
        listener, _, writer = await _listening(monkeypatch)
        writer.proxy = proxy
        await listener.stop()
        assert writer.expires == [600, 0, 0]
        assert writer.closed and listener.state == "stopped"

    asyncio.run(scenario())


def test_register_deadline_during_a_split_invite_preserves_its_body(monkeypatch):
    async def scenario():
        rings = []
        listener, reader, writer = await _listening(monkeypatch, on_ring=rings.append)
        loop = asyncio.get_running_loop()
        now = loop.time
        body = b"v=0\r\n"
        try:
            monkeypatch.setattr(loop, "time", lambda: now() + 539)
            reader.feed_data(
                b"INVITE sip:ha@example.invalid SIP/2.0\r\n"
                b"From: <sip:door@example.invalid>\r\nCall-ID: split\r\n"
                b"CSeq: 1 INVITE\r\nContent-Length: 5\r\n\r\nv="
            )
            await asyncio.sleep(0)
            monkeypatch.setattr(loop, "time", lambda: now() + 541)
            await asyncio.sleep(0.01)
            reader.feed_data(body[2:])
            await asyncio.sleep(0.01)
            assert [ring.call_id for ring in rings] == ["split"]
            assert rings[0].raw_invite.endswith(body)
            assert writer.expires == [600, 600]
        finally:
            await listener.stop()

    asyncio.run(scenario())


def test_successful_registration_resets_reconnect_delay(monkeypatch):
    listener = sip_listener.SipListener("gateway.invalid", "ha", "test", "example.invalid")
    delays = []

    async def connect():
        if len(delays) == 2:
            listener._set_state("registered")
        raise ConnectionResetError

    async def retry(waiter, timeout):
        waiter.close()
        delays.append(timeout)
        if len(delays) < 3:
            raise TimeoutError

    listener._connect_register_and_read = connect
    monkeypatch.setattr(asyncio, "wait_for", retry)
    asyncio.run(listener._main_loop())
    assert delays == [2, 5, 2]
