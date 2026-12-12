"""SIP response correlation tests for the synchronous unlock client."""

from __future__ import annotations

import asyncio
import importlib.util
import socket
import sys
import types
from pathlib import Path
from unittest.mock import Mock

import pytest

_PKG_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "abb_welcome"


def _load(name: str) -> types.ModuleType:
    package = sys.modules.setdefault("abb_sip_correlation_test", types.ModuleType("abb_sip_correlation_test"))
    package.__path__ = [str(_PKG_DIR)]
    full_name = f"abb_sip_correlation_test.{name}"
    if full_name not in sys.modules:
        spec = importlib.util.spec_from_file_location(full_name, _PKG_DIR / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[full_name] = module
        spec.loader.exec_module(module)
    return sys.modules[full_name]


_load("redaction")
sip_client = _load("sip_client")


_COMPACT = (
    b"\r\n\r\n\r\nMESSAGE sip:ha@example.invalid SIP/2.0\r\n"
    b"v: SIP/2.0/TCP example.invalid;branch=one\r\n"
    b"f: <sip:door@example.invalid>\r\nt: <sip:ha@example.invalid>\r\n"
    b"i: ring\r\nCSeq: 2 MESSAGE\r\nm: <sip:door@example.invalid>\r\n"
    b"c: text/plain\r\nl: 5\r\n\r\nhello"
)
_FINAL = (
    b"SIP/2.0 200 OK\r\nCall-ID: unlock\r\nCSeq: 3 MESSAGE\r\n"
    b"Content-Length: 0\r\n\r\n"
)


def _assert_frames(first, second):
    headers = dict(first.headers)
    assert first.start_line == "MESSAGE sip:ha@example.invalid SIP/2.0"
    assert (headers["Call-ID"], headers["CSeq"]) == ("ring", "2 MESSAGE")
    assert headers["Via"].endswith("branch=one")
    assert headers["From"] == headers["Contact"] == "<sip:door@example.invalid>"
    assert headers["To"] == "<sip:ha@example.invalid>"
    assert headers["Content-Type"] == "text/plain"
    assert first.body == b"hello"
    assert second.start_line == "SIP/2.0 200 OK"
    assert dict(second.headers)["Call-ID"] == "unlock"


def test_short_connection_reads_keepalive_compact_headers_and_next_frame():
    client, gateway = socket.socketpair()
    with client, gateway:
        client.settimeout(1)
        gateway.sendall(_COMPACT + _FINAL)
        stream = sip_client.SipStream(client)
        _assert_frames(stream.recv_frame(), stream.recv_frame())


@pytest.mark.parametrize("role", ["listener", "dialer"])
def test_async_connection_preserves_body_and_boundaries_after_keepalive(role):
    async def scenario():
        if role == "listener":
            read = _load("sip_listener").SipListener(
                "gateway.invalid", "ha", "synthetic", "example.invalid"
            )._read_frame
        else:
            read = _load("intercom_dialer")._read_frame
        reader = asyncio.StreamReader()
        reader.feed_data(_COMPACT + _FINAL)
        reader.feed_eof()
        _assert_frames(await read(reader), await read(reader))

    asyncio.run(scenario())


def test_wrong_transaction_and_partial_frames_do_not_extend_timeout(monkeypatch):
    elapsed = 0.0
    monkeypatch.setattr(sip_client, "time", types.SimpleNamespace(monotonic=lambda: elapsed))
    chunks = iter([_FINAL.replace(b"unlock", b"other"), _FINAL[:10], _FINAL[10:]])
    sock = Mock()
    sock.gettimeout.return_value = 1.0

    def recv(_size):
        nonlocal elapsed
        elapsed += 0.6
        return next(chunks)

    sock.recv.side_effect = recv
    with pytest.raises(TimeoutError):
        sip_client.SipStream(sock).recv_final_response(
            call_id="unlock", cseq_number=3, cseq_method="MESSAGE"
        )
    assert sock.recv.call_count == 2
    sock.settimeout.assert_called_with(1.0)


def test_register_uses_case_insensitive_folded_proxy_challenge():
    sent = []

    class Socket:
        timeout = 1.0

        def sendall(self, packet):
            sent.append(packet.decode())

        def gettimeout(self):
            return self.timeout

        def settimeout(self, value):
            self.timeout = value

        def recv(self, _size):
            headers = dict(line.split(": ", 1) for line in sent[-1].split("\r\n")[1:] if line)
            status = "200 OK" if len(sent) == 2 else "407 Proxy Authentication Required"
            extra = "" if len(sent) == 2 else (
                'proxy-authenticate: Digest realm="gateway",\r\n nonce="one", qop="auth"\r\n'
            )
            return (
                f"SIP/2.0 {status}\r\nCall-ID: {headers['Call-ID']}\r\n"
                f"CSeq: {headers['CSeq']}\r\n{extra}l: 0\r\n\r\n"
            ).encode()

    gw = sip_client.GatewayConfig("example.invalid", "192.0.2.10", 5061, "tls")
    sip_client._register_client(
        sip_client.SipStream(Socket()), "192.0.2.20", 40000, gw, "ha", "synthetic"
    )
    assert len(sent) == 2
    assert "CSeq: 2 REGISTER" in sent[1]
    assert "Proxy-Authorization: Digest " in sent[1]


def _response(
    status: int,
    *,
    call_id: str,
    cseq: str,
) -> object:
    return sip_client.SipFrame(
        start_line=f"SIP/2.0 {status} Response",
        headers=[("Call-ID", call_id), ("CSeq", cseq)],
        body=b"",
    )


def test_final_response_requires_exact_call_id_and_cseq() -> None:
    frames = [
        sip_client.SipFrame(
            start_line="INVITE sip:ha@example.invalid SIP/2.0",
            headers=[("Call-ID", "ring"), ("CSeq", "1 INVITE")],
            body=b"",
        ),
        _response(200, call_id="other", cseq="1 MESSAGE"),
        _response(200, call_id="unlock", cseq="2 MESSAGE"),
        _response(180, call_id="unlock", cseq="1 MESSAGE"),
        _response(200, call_id="unlock", cseq="1 MESSAGE"),
    ]

    sock = Mock()
    sock.gettimeout.return_value = 1.0
    stream = sip_client.SipStream(sock)
    stream.recv_frame = lambda _deadline: frames.pop(0)
    result = stream.recv_final_response(
        call_id="unlock",
        cseq_number=1,
        cseq_method="MESSAGE",
    )

    assert result.status_code() == 200
    assert result.header("Call-ID") == "unlock"
    assert result.header("CSeq") == "1 MESSAGE"
    assert frames == []


def test_matching_response_preserves_invite_provisional_response() -> None:
    frames = [
        sip_client.SipFrame(
            start_line="INVITE sip:ha@example.invalid SIP/2.0",
            headers=[("Call-ID", "ring"), ("CSeq", "1 INVITE")],
            body=b"",
        ),
        _response(183, call_id="outbound", cseq="2 INVITE"),
        _response(200, call_id="outbound", cseq="2 INVITE"),
    ]

    sock = Mock()
    sock.gettimeout.return_value = 1.0
    stream = sip_client.SipStream(sock)
    stream.recv_frame = lambda _deadline: frames.pop(0)
    result = stream.recv_response(
        call_id="outbound",
        cseq_number=2,
        cseq_method="INVITE",
    )

    assert result.status_code() == 183
    assert len(frames) == 1


def test_plain_message_correlates_initial_and_authenticated_responses() -> None:
    challenge = _response(407, call_id="placeholder", cseq="1 MESSAGE")
    challenge.headers.append(
        (
            "Proxy-Authenticate",
            'Digest realm="welcome", nonce="nonce", algorithm=MD5, qop="auth"',
        )
    )

    class Socket:
        def __init__(self) -> None:
            self.sent: list[bytes] = []

        def sendall(self, data: bytes) -> None:
            self.sent.append(data)

    class Stream:
        def __init__(self) -> None:
            self.sock = Socket()
            self.calls: list[tuple[str, int, str]] = []

        def recv_final_response(
            self,
            *,
            call_id: str,
            cseq_number: int,
            cseq_method: str,
        ):
            self.calls.append((call_id, cseq_number, cseq_method))
            if len(self.calls) == 1:
                challenge.headers[0] = ("Call-ID", call_id)
                return challenge
            return _response(200, call_id=call_id, cseq="2 MESSAGE")

    stream = Stream()
    gateway = sip_client.GatewayConfig(
        sip_domain="example.invalid",
        gw_host="192.0.2.10",
        gw_port=5060,
        transport="tcp",
    )

    response = sip_client._send_plain_message(
        stream,
        "192.0.2.20",
        40000,
        gateway,
        "ha",
        "secret",
        "sip:door@example.invalid",
        "1",
    )

    call_id = stream.calls[0][0]
    assert stream.calls == [
        (call_id, 1, "MESSAGE"),
        (call_id, 2, "MESSAGE"),
    ]
    assert response.status_code() == 200
    assert len(stream.sock.sent) == 2


def test_register_correlates_its_response() -> None:
    class Socket:
        def sendall(self, _data: bytes) -> None:
            return None

    class Stream:
        def __init__(self) -> None:
            self.sock = Socket()
            self.call: tuple[str, int, str] | None = None

        def recv_final_response(
            self,
            *,
            call_id: str,
            cseq_number: int,
            cseq_method: str,
        ):
            self.call = (call_id, cseq_number, cseq_method)
            return _response(200, call_id=call_id, cseq="1 REGISTER")

    stream = Stream()
    gateway = sip_client.GatewayConfig(
        sip_domain="example.invalid",
        gw_host="192.0.2.10",
        gw_port=5060,
        transport="tcp",
    )

    sip_client._register_client(
        stream,
        "192.0.2.20",
        40000,
        gateway,
        "ha",
        "secret",
    )

    assert stream.call is not None
    assert stream.call[1:] == (1, "REGISTER")
