"""The dialer withholds calls right after the gateway ended or refused one."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import types
from pathlib import Path

import pytest

_PKG_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "abb_welcome"
_PACKAGE = "abb_dial_holdoff_test"


def _load(name: str) -> types.ModuleType:
    package = sys.modules.setdefault(_PACKAGE, types.ModuleType(_PACKAGE))
    package.__path__ = [str(_PKG_DIR)]
    full_name = f"{_PACKAGE}.{name}"
    if full_name not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            full_name, _PKG_DIR / f"{name}.py"
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[full_name] = module
        spec.loader.exec_module(module)
    return sys.modules[full_name]


_load("redaction")
intercom = _load("intercom_dialer")

DOOR = intercom.Door("Door", "sip:100000001@example.invalid", station_id="100000001")


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


class _Gateway:
    """Writer stand-in that answers every INVITE with one status."""

    def __init__(self, dialer, status: str) -> None:
        self._dialer = dialer
        self.status = status
        self.invites = 0
        self.requests = []

    def write(self, data: bytes) -> None:
        head = data.decode().split("\r\n\r\n", 1)[0].split("\r\n")
        headers = dict(line.split(": ", 1) for line in head[1:])
        self.requests.append((head[0], headers))
        if not head[0].startswith("INVITE "):
            return
        self.invites += 1
        self.reply(headers, self.status)

    def reply(self, headers, status, **extra):
        self._dialer._inbound_queue.put_nowait(
            intercom.SipFrame(
                start_line=f"SIP/2.0 {status}",
                headers=[
                    *extra.items(),
                    ("Call-ID", headers["Call-ID"]),
                    ("CSeq", headers["CSeq"]),
                    ("To", headers["To"] + ";tag=remote"),
                    ("Contact", "<sip:100000001@192.0.2.10:5061>"),
                ],
                body=b"",
                raw=b"",
            )
        )

    async def drain(self) -> None:
        return None

    def is_closing(self) -> bool:
        return False


@pytest.fixture
def clock(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(intercom.time, "monotonic", clock.monotonic)
    return clock


def _dialer(status: str = "200 OK"):
    dialer = intercom.IntercomDialer(
        "192.0.2.10", "synthetic-user", "synthetic-password", "example.invalid"
    )
    dialer._local_ip, dialer._local_port = "192.0.2.20", 40000
    dialer._registered = True
    dialer._reader_task = types.SimpleNamespace(done=lambda: False)
    gateway = _Gateway(dialer, status)
    dialer._writer = gateway
    return dialer, gateway


async def _dial(dialer):
    return await dialer.dial(DOOR, audio_port=6000, video_port=6002)


def test_camera_selection_cannot_be_sent_on_a_replacement_call():
    async def scenario():
        dialer, gateway = _dialer()
        call = await _dial(dialer)
        with pytest.raises(intercom.GatewayBusyError):
            await dialer.send_active_message("d:2", call_id="previous", timeout=0.01)
        assert not any(line.startswith("MESSAGE ") for line, _ in gateway.requests)
        with pytest.raises(TimeoutError):
            await dialer.send_active_message("d:2", call_id=call.call_id, timeout=0.01)
        line, headers = gateway.requests[-1]
        assert line.startswith("MESSAGE ")
        assert headers["Call-ID"] == call.call_id

    asyncio.run(scenario())


@pytest.mark.parametrize("final", ["200 OK", "403 Forbidden"])
def test_camera_selection_uses_the_reply_to_the_authenticated_retry(final):
    async def scenario():
        dialer, gateway = _dialer()
        call = await _dial(dialer)
        send = gateway.write
        commands = []

        def respond(data):
            send(data)
            line, headers = gateway.requests[-1]
            assert line.startswith("MESSAGE ")
            assert data.endswith(b"\r\n\r\nd:2")
            commands.append(headers)
            if len(commands) == 1:
                gateway.reply(headers, "407 Proxy Authentication Required", **{
                    "Proxy-Authenticate": 'Digest realm="example.invalid", nonce="test"',
                })
            else:
                gateway.reply(commands[0], "200 OK")
                gateway.reply(headers, final)

        gateway.write = respond
        request = dialer.send_active_message("d:2", call_id=call.call_id)
        if final.startswith("403"):
            with pytest.raises(RuntimeError, match="MESSAGE rejected"):
                await request
        else:
            response = await request
            assert response.header("CSeq") == commands[1]["CSeq"]
        first, retry = commands
        assert retry["Call-ID"] == first["Call-ID"] == call.call_id
        assert retry["Via"] != first["Via"]
        assert "Proxy-Authorization" in retry

    asyncio.run(scenario())


def _gateway_hangs_up(dialer, call) -> None:
    dialer._finish_call(call.call_id, "remote_bye")


def test_reconnects_after_a_gateway_hangup_send_no_invite_until_the_holdoff_ends(
    clock,
):
    async def scenario():
        dialer, gateway = _dialer()
        call = await _dial(dialer)
        clock.now += 60
        _gateway_hangs_up(dialer, call)

        for elapsed in (0.1, 1.0, 2.9):
            clock.now = 1060 + elapsed
            with pytest.raises(intercom.GatewayBusyError, match="retry in"):
                await _dial(dialer)
        assert gateway.invites == 1

        clock.now = 1060 + intercom.DIAL_HOLDOFF_INITIAL
        await _dial(dialer)
        assert gateway.invites == 2

    asyncio.run(scenario())


def test_holdoff_doubles_while_calls_keep_failing_and_is_capped(clock):
    async def scenario():
        dialer, gateway = _dialer("486 Busy Here")
        waits = []
        for _ in range(5):
            with pytest.raises(RuntimeError, match="INVITE rejected"):
                await _dial(dialer)
            waits.append(dialer._dial_not_before - clock.now)
            with pytest.raises(intercom.GatewayBusyError):
                await _dial(dialer)
            clock.now = dialer._dial_not_before
        assert waits == [3.0, 6.0, 12.0, 15.0, 15.0]
        assert gateway.invites == 5

    asyncio.run(scenario())


def test_an_answered_call_restarts_the_holdoff(clock):
    async def scenario():
        dialer, gateway = _dialer("486 Busy Here")
        for _ in range(3):
            with pytest.raises(RuntimeError, match="INVITE rejected"):
                await _dial(dialer)
            clock.now = dialer._dial_not_before

        gateway.status = "200 OK"
        call = await _dial(dialer)
        clock.now += 1
        _gateway_hangs_up(dialer, call)
        assert dialer._dial_not_before - clock.now == intercom.DIAL_HOLDOFF_INITIAL

    asyncio.run(scenario())


def test_hanging_up_locally_does_not_delay_the_next_call(clock):
    async def scenario():
        dialer, gateway = _dialer()
        call = await _dial(dialer)
        dialer._finish_call(call.call_id, "local_bye")
        await _dial(dialer)
        assert gateway.invites == 2

    asyncio.run(scenario())


def test_queued_viewers_respect_a_refusal_and_ack_it_once():
    async def scenario():
        dialer, gateway = _dialer("486 Busy Here")
        results = await asyncio.gather(_dial(dialer), _dial(dialer), return_exceptions=True)
        assert isinstance(results[1], intercom.GatewayBusyError)
        assert gateway.invites == 1
        (invite, original), (ack, reply) = gateway.requests
        assert ack == invite.replace("INVITE ", "ACK ")
        assert reply["Via"] == original["Via"]
        assert reply["From"] == original["From"]
        assert reply["To"] == original["To"] + ";tag=remote"
        assert reply["CSeq"] == original["CSeq"].replace("INVITE", "ACK")

    asyncio.run(scenario())


def test_invite_challenge_after_trying_and_stale_final_response():
    async def scenario():
        dialer, gateway = _dialer("100 Trying")
        send = gateway.write

        def write(data):
            send(data)
            line, headers = gateway.requests[-1]
            if not line.startswith("INVITE "):
                return
            if gateway.invites == 1:
                gateway.reply(headers, "407 Proxy Authentication Required", **{
                    "Proxy-Authenticate": 'Digest realm="example.invalid", nonce="test"',
                })
            else:
                gateway.reply(gateway.requests[0][1], "486 Busy Here")
                gateway.reply(headers, "200 OK")

        gateway.write = write
        call = await _dial(dialer)
        assert [line.split()[0] for line, _ in gateway.requests] == [
            "INVITE", "ACK", "INVITE", "ACK"
        ]
        first, rejected, retry, accepted = (h for _, h in gateway.requests)
        assert first["Via"] == rejected["Via"] != retry["Via"]
        assert retry["Via"] != accepted["Via"]
        assert retry["CSeq"] == f"{call.invite_cseq} INVITE"
        assert accepted["CSeq"] == f"{call.invite_cseq} ACK"
        assert gateway.requests[-1][0].startswith("ACK sip:100000001@192.0.2.10:5061 ")

    asyncio.run(scenario())


def test_dialer_registers_with_a_proxy_challenge_and_new_sequence():
    async def scenario():
        dialer, gateway = _dialer()
        write = gateway.write

        def respond(data):
            write(data)
            _, headers = gateway.requests[-1]
            if len(gateway.requests) == 1:
                gateway.reply(headers, "407 Proxy Authentication Required", **{
                    "Proxy-Authenticate": 'Digest realm="example.invalid", nonce="test", qop="auth"',
                })
            else:
                gateway.reply(headers, "200 OK")

        gateway.write = respond
        dialer._cseq = 4
        await dialer._register(600)
        first, retry = [headers for _, headers in gateway.requests]
        assert retry["Call-ID"] == first["Call-ID"]
        assert retry["CSeq"] == "5 REGISTER"
        assert "qop=auth" in retry["Proxy-Authorization"]
        assert dialer._cseq == 6

    asyncio.run(scenario())


@pytest.mark.parametrize("final", ["487 Request Terminated", "200 OK"])
def test_timed_out_provisional_call_is_released_and_not_redialed(monkeypatch, final):
    async def scenario():
        dialer, gateway = _dialer("183 Session Progress")
        send = gateway.write

        def write(data):
            send(data)
            line, headers = gateway.requests[-1]
            if line.startswith("CANCEL "):
                gateway.reply(headers, "200 OK")
                gateway.reply(gateway.requests[0][1], final)
            elif line.startswith("BYE "):
                gateway.reply(headers, "200 OK")

        gateway.write = write
        monkeypatch.setattr(intercom, "INVITE_TIMEOUT", 0.02)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(_dial(dialer), 0.5)
        assert dialer.camera_count_target is None
        assert not dialer.in_call
        methods = [line.split()[0] for line, _ in gateway.requests]
        assert methods == ["INVITE", "CANCEL", "ACK"] + (["BYE"] if final == "200 OK" else [])
        original, cancel, ack = [h for _, h in gateway.requests[:3]]
        for key in ("To", "Via", "From", "Call-ID"):
            assert cancel[key] == original[key]
        assert cancel["CSeq"] == original["CSeq"].replace("INVITE", "CANCEL")
        assert (ack["Via"] == original["Via"]) is (final.startswith("487"))
        with pytest.raises(intercom.GatewayBusyError):
            await _dial(dialer)
        assert gateway.invites == 1

    asyncio.run(scenario())


def test_control_connection_eof_ends_the_media_call():
    async def scenario():
        dialer, _ = _dialer()
        call = await _dial(dialer)
        dialer._reader = asyncio.StreamReader()
        dialer._reader.feed_eof()
        await dialer._reader_loop()
        assert not dialer.in_call
        assert await asyncio.wait_for(dialer.wait_call_end(call.call_id), 0.2) == "connection_lost"

    asyncio.run(scenario())


@pytest.mark.parametrize("reason", ["remote_bye", "connection_lost"])
def test_call_ending_in_the_same_read_as_its_answer_is_not_published(reason):
    async def scenario():
        dialer, gateway = _dialer()
        reader = dialer._reader = asyncio.StreamReader()
        dialer._reader_task = asyncio.create_task(dialer._reader_loop())

        def reply(headers, _status):
            dialog = (
                f"Call-ID: {headers['Call-ID']}\r\nFrom: {headers['From']}\r\n"
                f"To: {headers['To']};tag=remote\r\n"
            )
            reader.feed_data((
                f"SIP/2.0 200 OK\r\n{dialog}CSeq: {headers['CSeq']}\r\n"
                "Content-Length: 0\r\n\r\n"
            ).encode())
            if reason == "remote_bye":
                reader.feed_data((
                    f"BYE sip:ha@example.invalid SIP/2.0\r\n{dialog}"
                    "CSeq: 3 BYE\r\nContent-Length: 0\r\n\r\n"
                ).encode())
            else:
                reader.feed_eof()

        gateway.reply = reply
        try:
            with pytest.raises(intercom.GatewayBusyError):
                await asyncio.wait_for(_dial(dialer), 1)
            assert not dialer.in_call
            assert dialer.camera_count_target is None
            with pytest.raises(intercom.GatewayBusyError):
                await _dial(dialer)
            assert gateway.invites == 1
            assert any(line.startswith("ACK ") for line, _ in gateway.requests)
        finally:
            if not reader.at_eof():
                reader.feed_eof()
            await dialer._reader_task

    asyncio.run(scenario())


def test_no_provisional_response_does_not_send_premature_cancel(monkeypatch):
    async def scenario():
        dialer, gateway = _dialer()
        gateway.reply = lambda *_args: None
        monkeypatch.setattr(intercom, "INVITE_TIMEOUT", 0.02)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(_dial(dialer), 0.5)
        assert [line.split()[0] for line, _ in gateway.requests] == ["INVITE"]
        with pytest.raises(intercom.GatewayBusyError):
            await _dial(dialer)
        assert gateway.invites == 1

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "route, target, hop",
    [
        ("sip:near.invalid;transport=tls;lr", "sip:100000001@192.0.2.10:5061", "sip:near.invalid;transport=tls;lr"),
        ("sip:strict.invalid", "sip:strict.invalid", "sip:100000001@192.0.2.10:5061"),
    ],
)
def test_outgoing_dialog_uses_the_return_route_for_ack_and_bye(route, target, hop):
    async def scenario():
        dialer, gateway = _dialer()
        write = gateway.write
        reply = gateway.reply

        def send(data):
            write(data)
            line, headers = gateway.requests[-1]
            if line.startswith("BYE "):
                reply(headers, "200 OK")

        gateway.write = send
        gateway.reply = lambda headers, status: reply(headers, status, **{"Record-Route": f"<{route}>"})
        call = await _dial(dialer)
        await dialer.hangup(call_id=call.call_id)
        _, (ack, a), (bye, b) = gateway.requests
        assert ack.startswith(f"ACK {target} ")
        assert bye.startswith(f"BYE {target} ")
        assert a["Route"] == b["Route"] == f"<{hop}>"

    asyncio.run(scenario())
