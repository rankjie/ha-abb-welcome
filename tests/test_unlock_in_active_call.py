"""Door unlock during incoming and outgoing calls with the same station."""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import sys
import types
from pathlib import Path
from unittest.mock import Mock

import pytest
from test_ringing_unanswered import _ring, _ringing_listener

_PKG_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "abb_welcome"
_PACKAGE = "abb_active_call_unlock_test"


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


const = _load("const")
_load("redaction")
sip_client = _load("sip_client")
intercom = _load("intercom_dialer")

FRONT = {
    "name": "Front",
    "station_id": "100000001",
    "address": "sip:100000001@example.invalid",
    "body": "1",
    "index": 0,
}
BACK = {
    "name": "Back",
    "station_id": "100000002",
    "address": "sip:100000002@example.invalid",
    "body": "1",
    "index": 1,
}
FRONT_TARGET = "sip:100000001@example.invalid;transport=tls"
BACK_TARGET = "sip:100000002@example.invalid;transport=tls"
OK = [("200 OK", {})]
CHALLENGE = 'Digest realm="gateway", nonce="abc123", qop="auth"'


def _parse_request(raw: str) -> tuple[str, dict[str, str], str]:
    head, _, body = raw.partition("\r\n\r\n")
    request_line, *lines = head.split("\r\n")
    headers = {}
    for line in lines:
        key, _, value = line.partition(":")
        headers[key.strip()] = value.strip()
    return request_line, headers, body


class _Gateway:
    """Writer stand-in that answers each request from a script."""

    def __init__(self, dialer, scripts, *, fail_write: bool = False) -> None:
        self._dialer = dialer
        self._scripts = list(scripts)
        self._fail_write = fail_write
        self.requests: list[str] = []
        self.closing = False

    def write(self, data: bytes) -> None:
        if self._fail_write:
            raise ConnectionResetError("synthetic reset")
        raw = data.decode()
        self.requests.append(raw)
        _, headers, _ = _parse_request(raw)
        base = {"Call-ID": headers["Call-ID"], "CSeq": headers["CSeq"]}
        for status, extra in self._scripts.pop(0) if self._scripts else []:
            self._dialer._inbound_queue.put_nowait(
                intercom.SipFrame(
                    start_line=f"SIP/2.0 {status}",
                    headers=list({**base, **extra}.items()),
                    body=b"",
                    raw=b"",
                )
            )

    async def drain(self) -> None:
        return None

    def is_closing(self) -> bool:
        return self.closing

    def close(self) -> None:
        self.closing = True

    async def wait_closed(self) -> None:
        return None


def _dialer(station_id: str | None = "100000002", scripts=(OK,), **gateway_options):
    dialer = intercom.IntercomDialer(
        "192.0.2.10", "synthetic-user", "synthetic-password", "example.invalid"
    )
    dialer._local_ip, dialer._local_port = "192.0.2.20", 40000
    dialer._cseq = 7
    gateway = _Gateway(dialer, scripts, **gateway_options)
    dialer._writer = gateway
    if station_id is not None:
        dialer._call = intercom.CallState(
            door=intercom.Door(
                "Door", f"sip:{station_id}@example.invalid", station_id=station_id
            ),
            call_id="dialog-call",
            local_tag="dialog-local",
            remote_tag="dialog-remote",
            invite_cseq=3,
            request_uri=f"sip:{station_id}@example.invalid",
            remote_contact=f"sip:{station_id}@192.0.2.10:5061",
            audio_local_port=6000,
            video_local_port=6002,
            answer=intercom.ParsedSdp(),
        )
    return dialer, gateway


@pytest.mark.parametrize(
    "call_station, asked, expected",
    [
        ("100000001", "100000001", True),
        ("100000001", "100000002", False),
        ("100000001", "", False),
        ("", "", False),
        (None, "100000001", False),
    ],
)
def test_dialer_knows_the_station_of_its_call(call_station, asked, expected):
    dialer, _ = _dialer(call_station)
    assert dialer.in_call_with(asked) is expected


def test_unlock_message_is_sent_out_of_dialog_on_the_dialer_connection():
    async def scenario():
        dialer, gateway = _dialer()
        assert await dialer.send_unlock_message("100000002", BACK_TARGET, "1") is True
        assert len(gateway.requests) == 1
        request_line, headers, body = _parse_request(gateway.requests[0])
        assert request_line == f"MESSAGE {BACK_TARGET} SIP/2.0"
        assert headers["To"] == f"<{BACK_TARGET}>"
        assert headers["CSeq"] == "1 MESSAGE"
        assert headers["Content-Type"] == "text/plain"
        assert headers["Content-Length"] == "1"
        assert body == "1"
        assert headers["Call-ID"].endswith("@example.invalid")
        assert headers["Call-ID"] != "dialog-call"
        assert headers["From"].startswith(
            "<sip:synthetic-user@example.invalid;transport=tls>;tag="
        )
        assert "dialog-local" not in headers["From"]
        assert headers["Via"].startswith("SIP/2.0/TLS 192.0.2.20:40000;branch=z9hG4bK-")
        assert "Authorization" not in headers
        assert dialer._cseq == 7
        assert dialer.in_call_with("100000002")

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "script",
    [
        [("100 Trying", {}), ("200 OK", {})],
        [("200 OK", {"Call-ID": "other-transaction"}), ("200 OK", {})],
        [("200 OK", {"CSeq": "9 MESSAGE"}), ("200 OK", {})],
    ],
)
def test_only_the_matching_final_response_counts(script):
    async def scenario():
        dialer, gateway = _dialer(scripts=[script])
        assert await dialer.send_unlock_message("100000002", BACK_TARGET, "1") is True
        assert len(gateway.requests) == 1

    asyncio.run(scenario())


@pytest.mark.parametrize("status", ["486 Busy Here", "403 Forbidden", "500 Error"])
def test_non_200_final_response_fails_after_one_send_and_is_logged(status, caplog):
    async def scenario():
        dialer, gateway = _dialer(scripts=[[(status, {})]])
        with caplog.at_level(logging.WARNING):
            assert (
                await dialer.send_unlock_message("100000002", BACK_TARGET, "1") is False
            )
        assert len(gateway.requests) == 1

    asyncio.run(scenario())
    assert any(
        record.levelno >= logging.WARNING
        and "unlock MESSAGE rejected" in record.getMessage()
        for record in caplog.records
    )


@pytest.mark.parametrize(
    "status, challenge_header, auth_header",
    [
        ("401 Unauthorized", "WWW-Authenticate", "Authorization"),
        (
            "407 Proxy Authentication Required",
            "Proxy-Authenticate",
            "Proxy-Authorization",
        ),
    ],
)
def test_challenge_is_answered_once_in_the_same_transaction(
    status, challenge_header, auth_header
):
    async def scenario():
        dialer, gateway = _dialer(
            scripts=[[(status, {challenge_header: CHALLENGE})], OK]
        )
        assert await dialer.send_unlock_message("100000002", BACK_TARGET, "1") is True
        assert len(gateway.requests) == 2
        first = _parse_request(gateway.requests[0])
        _, headers, body = _parse_request(gateway.requests[1])
        assert headers["CSeq"] == "2 MESSAGE"
        assert headers["Call-ID"] == first[1]["Call-ID"]
        assert headers["From"] == first[1]["From"]
        assert headers["To"] == first[1]["To"]
        assert headers["Via"] != first[1]["Via"]
        assert headers[auth_header].startswith(
            'Digest username="synthetic-user", realm="gateway", nonce="abc123", '
            f'uri="{BACK_TARGET}", response="'
        )
        assert body == "1"
        assert dialer._cseq == 7

    asyncio.run(scenario())


def test_repeated_challenge_fails_without_a_third_send():
    async def scenario():
        challenge = ("401 Unauthorized", {"WWW-Authenticate": CHALLENGE})
        dialer, gateway = _dialer(scripts=[[challenge], [challenge]])
        assert await dialer.send_unlock_message("100000002", BACK_TARGET, "1") is False
        assert len(gateway.requests) == 2

    asyncio.run(scenario())


@pytest.mark.parametrize("challenge", [
    {},
    {"WWW-Authenticate": 'Digest realm="example.invalid"'},
    {"WWW-Authenticate": CHALLENGE + ", algorithm=SHA-256"},
    {"WWW-Authenticate": 'Digest realm="gateway", nonce="test", qop="auth-int"'},
])
def test_unusable_challenge_fails_without_a_resend(challenge):
    async def scenario():
        dialer, gateway = _dialer(scripts=[[("401 Unauthorized", challenge)]])
        assert await dialer.send_unlock_message("100000002", BACK_TARGET, "1") is False
        assert len(gateway.requests) == 1

    asyncio.run(scenario())


def test_legacy_challenge_without_qop_uses_the_legacy_digest():
    async def scenario():
        challenge = {"WWW-Authenticate": 'Digest realm="gateway", nonce="test"'}
        dialer, gateway = _dialer(scripts=[[("401 Unauthorized", challenge)], OK])
        assert await dialer.send_unlock_message("100000002", BACK_TARGET, "1")
        _, headers, _ = _parse_request(gateway.requests[1])
        value = headers["Authorization"]
        assert "qop=" not in value and "cnonce=" not in value and "nc=" not in value
        from hashlib import md5
        a1 = md5(b"synthetic-user:gateway:synthetic-password").hexdigest()
        a2 = md5(f"MESSAGE:{BACK_TARGET}".encode()).hexdigest()
        response = md5(f"{a1}:test:{a2}".encode()).hexdigest()
        assert f'response="{response}"' in value

    asyncio.run(scenario())


def test_missing_response_times_out_as_failure():
    async def scenario():
        dialer, gateway = _dialer(scripts=[[]])
        assert (
            await dialer.send_unlock_message(
                "100000002", BACK_TARGET, "1", timeout=0.05
            )
            is False
        )
        assert len(gateway.requests) == 1

    asyncio.run(scenario())


def test_connection_error_fails_instead_of_raising():
    async def scenario():
        dialer, gateway = _dialer(fail_write=True)
        assert await dialer.send_unlock_message("100000002", BACK_TARGET, "1") is False
        assert gateway.requests == []

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "call_station, asked, closing",
    [
        ("100000002", "100000001", False),
        (None, "100000001", False),
        ("", "", False),
        ("100000001", "100000001", True),
    ],
)
def test_refuses_without_sending_unless_the_call_is_with_that_station(
    call_station, asked, closing
):
    async def scenario():
        dialer, gateway = _dialer(call_station)
        gateway.closing = closing
        assert await dialer.send_unlock_message(asked, BACK_TARGET, "1") is None
        assert gateway.requests == []

    asyncio.run(scenario())


def _client(*, strategy: str = "hybrid", doors=(FRONT, BACK), **codes):
    return sip_client.SIPClient(
        host="192.0.2.10",
        username="synthetic-user",
        password="synthetic-password",
        domain="example.invalid",
        doors=list(doors),
        unlock_strategy=strategy,
        **codes,
    )


def test_invite_route_message_describes_only_non_default_doors():
    client = _client()
    assert client.invite_route_message(FRONT) is None
    assert client.invite_route_message(BACK) == sip_client.UnlockMessage(
        station_id="100000002", target_uri=BACK_TARGET, body="1"
    )


@pytest.mark.parametrize(
    "strategy, front_on_invite_route",
    [("hybrid", False), ("standard", True), ("fast", False)],
)
def test_invite_route_message_follows_the_unlock_strategy(
    strategy, front_on_invite_route
):
    message = _client(strategy=strategy).invite_route_message(FRONT)
    assert (message is not None) is front_on_invite_route


def test_invite_route_message_is_none_for_an_unusable_door():
    assert _client().invite_route_message({"name": "Nothing"}) is None


@pytest.mark.parametrize(
    "address",
    [
        "sip:100000002@example.invalid",
        "sip:100000002@example.invalid;transport=tls",
    ],
)
def test_invite_route_message_targets_the_uri_the_invite_route_uses(address):
    door = {**BACK, "address": address}
    client = _client(doors=(FRONT, door))
    gw = sip_client._build_gateway_config("example.invalid", "192.0.2.10", "tls")
    session = sip_client._start_invite_call(
        sip_client.SipStream(_ScriptedSocket([])),
        "192.0.2.20",
        40000,
        gw,
        "synthetic-user",
        "synthetic-password",
        client._normalize_door(door, None),
        1.0,
        "192.0.2.20",
        "127.0.0.1",
    )
    session.close_media()
    assert client.invite_route_message(door).target_uri == session.target_uri == BACK_TARGET


@pytest.fixture(scope="module")
def button_module():
    stubs = {
        "homeassistant.components.button": {
            "ButtonEntity": type("ButtonEntity", (), {})
        },
        "homeassistant.config_entries": {"ConfigEntry": object},
        "homeassistant.const": {
            "EntityCategory": types.SimpleNamespace(DIAGNOSTIC="diagnostic")
        },
        "homeassistant.core": {"HomeAssistant": object, "callback": lambda f: f},
        "homeassistant.helpers.dispatcher": {
            "async_dispatcher_connect": lambda *args: (lambda: None)
        },
        "homeassistant.exceptions": {
            "HomeAssistantError": type("HomeAssistantError", (Exception,), {})
        },
        "homeassistant.helpers.entity_platform": {"AddEntitiesCallback": object},
        "homeassistant.helpers.entity_registry": {"async_get": lambda hass: None},
        f"{_PACKAGE}.coordinator": {"ABBWelcomeCoordinator": object},
        f"{_PACKAGE}.device": {"gateway_device_info": lambda data: {}},
    }
    with pytest.MonkeyPatch.context() as monkeypatch:
        for name, attrs in stubs.items():
            module = types.ModuleType(name)
            module.__dict__.update(attrs)
            monkeypatch.setitem(sys.modules, name, module)
        yield _load("button")


def _press(
    button_module,
    door,
    *,
    station=None,
    scripts=(OK,),
    second_lock=False,
    strategy="hybrid",
    with_dialer=True,
    ringing=None,
    **codes,
):
    """Press a door button; return (unlock_door calls, wire requests, error).

    ringing is the station id of an unanswered ring held by the SIP listener.
    """

    async def scenario():
        client = _client(strategy=strategy, **codes)
        client_calls = []
        client.unlock_door = (
            lambda *args, **kwargs: client_calls.append(
                args + tuple(sorted(kwargs.items()))
            )
            or True
        )
        dialer, gateway = _dialer(station, scripts)
        entry_data = {"intercom_dialer": dialer} if with_dialer else {}
        if ringing is not None:
            entry_data["sip_listener"] = types.SimpleNamespace(
                has_call_with_station=lambda station_id: station_id == ringing
            )

        async def executor(function, *args):
            return function(*args)

        hass = types.SimpleNamespace(
            data={const.DOMAIN: {"synthetic-entry": entry_data}},
            async_add_executor_job=executor,
        )
        button = button_module.ABBWelcomeDoorButton(
            client,
            door,
            "synthetic-gateway",
            "synthetic-entry",
            {},
            second_lock=second_lock,
        )
        button.hass = hass
        error = None
        try:
            await button.async_press()
        except button_module.HomeAssistantError as err:
            error = err
        return client_calls, gateway.requests, error

    return asyncio.run(scenario())


def test_non_default_door_unlocks_inside_the_active_call(button_module):
    client_calls, requests, error = _press(button_module, BACK, station="100000002")
    assert error is None
    assert client_calls == []
    assert len(requests) == 1
    request_line, headers, body = _parse_request(requests[0])
    assert request_line == f"MESSAGE {BACK_TARGET} SIP/2.0"
    assert headers["CSeq"] == "1 MESSAGE"
    assert body == "1"


def test_failure_inside_the_active_call_raises_without_a_second_invite(button_module):
    client_calls, requests, error = _press(
        button_module, BACK, station="100000002", scripts=[[("486 Busy Here", {})]]
    )
    assert "Failed to unlock door: Back" in str(error)
    assert client_calls == []
    assert len(requests) == 1


def test_standard_strategy_uses_the_active_call_for_every_door(button_module):
    client_calls, requests, error = _press(
        button_module, FRONT, station="100000001", strategy="standard"
    )
    assert error is None
    assert client_calls == []
    assert len(requests) == 1


@pytest.mark.parametrize(
    "door, station, strategy, with_dialer",
    [
        (FRONT, "100000001", "hybrid", True),
        (FRONT, "100000001", "fast", True),
        (BACK, "100000001", "hybrid", True),
        (BACK, None, "hybrid", True),
        (BACK, "100000002", "hybrid", False),
        (BACK, "", "hybrid", True),
    ],
)
def test_other_presses_keep_the_old_unlock_path(
    button_module, door, station, strategy, with_dialer
):
    client_calls, requests, error = _press(
        button_module,
        door,
        station=station,
        strategy=strategy,
        with_dialer=with_dialer,
    )
    assert error is None
    assert client_calls == [(door,)]
    assert requests == []


@pytest.mark.parametrize(
    "door, station, target, strategy",
    [
        (BACK, "100000002", BACK_TARGET, "hybrid"),
        # The second lock never takes the fast route, default door included.
        (FRONT, "100000001", FRONT_TARGET, "hybrid"),
        (FRONT, "100000001", FRONT_TARGET, "fast"),
    ],
)
def test_second_lock_unlocks_inside_the_active_call(
    button_module, door, station, target, strategy
):
    client_calls, requests, error = _press(
        button_module, door, station=station, second_lock=True, strategy=strategy
    )
    assert error is None
    assert client_calls == []
    assert len(requests) == 1
    request_line, _, body = _parse_request(requests[0])
    assert request_line == f"MESSAGE {target} SIP/2.0"
    assert body == "a"


@pytest.mark.parametrize("station", [None, "100000001"])
def test_second_lock_press_without_a_call_to_its_station_keeps_the_invite_route(
    button_module, station
):
    client_calls, requests, error = _press(
        button_module, BACK, station=station, second_lock=True
    )
    assert error is None
    assert client_calls == [(BACK, "a")]
    assert requests == []


@pytest.mark.parametrize("strategy", ["hybrid", "standard"])
def test_press_while_its_station_rings_unanswered_forces_the_fast_route(
    button_module, strategy
):
    client_calls, requests, error = _press(
        button_module, BACK, station=None, strategy=strategy, ringing="100000002"
    )
    assert error is None
    assert client_calls == [(BACK, ("force_fast", True))]
    assert requests == []


@pytest.mark.parametrize(
    "legacy_door",
    [
        {"name": "Back", "body": "b:100000002"},
        {"name": "Back", "address": "<sip:100000002@example.invalid;transport=tls>"},
    ],
    ids=["body", "address"],
)
def test_press_on_a_door_without_station_id_finds_its_ring(button_module, legacy_door):
    client_calls, requests, error = _press(
        button_module, legacy_door, station=None, ringing="100000002"
    )
    assert error is None
    assert client_calls == [(legacy_door, ("force_fast", True))]
    assert requests == []


def test_press_while_another_station_rings_keeps_the_old_unlock_path(button_module):
    client_calls, requests, error = _press(
        button_module, BACK, station=None, ringing="100000001"
    )
    assert error is None
    assert client_calls == [(BACK,)]
    assert requests == []


def test_second_lock_press_while_its_station_rings_keeps_the_invite_route(
    button_module,
):
    client_calls, requests, error = _press(
        button_module, BACK, station=None, second_lock=True, ringing="100000002"
    )
    assert error is None
    assert client_calls == [(BACK, "a")]
    assert requests == []


def test_active_dialer_call_wins_over_an_unanswered_ring(button_module):
    client_calls, requests, error = _press(
        button_module, BACK, station="100000002", ringing="100000002"
    )
    assert error is None
    assert client_calls == []
    assert len(requests) == 1


def test_press_during_the_dialer_hangup_falls_back_to_the_invite_route(button_module):
    async def scenario():
        client = _client()
        client_calls = []
        client.unlock_door = lambda *args: client_calls.append(args) or True
        dialer, gateway = _dialer("100000002", scripts=[])
        loop = asyncio.get_running_loop()

        def write(data: bytes) -> None:
            raw = data.decode()
            gateway.requests.append(raw)
            _, headers, _ = _parse_request(raw)
            frame = intercom.SipFrame(
                start_line="SIP/2.0 200 OK",
                headers=[("Call-ID", headers["Call-ID"]), ("CSeq", headers["CSeq"])],
                body=b"",
                raw=b"",
            )
            loop.call_later(0.2, dialer._inbound_queue.put_nowait, frame)

        gateway.write = write

        async def executor(function, *args):
            return function(*args)

        button = button_module.ABBWelcomeDoorButton(
            client, BACK, "synthetic-gateway", "synthetic-entry", {}
        )
        button.hass = types.SimpleNamespace(
            data={const.DOMAIN: {"synthetic-entry": {"intercom_dialer": dialer}}},
            async_add_executor_job=executor,
        )
        hangup = asyncio.create_task(dialer.hangup(call_id="dialog-call"))
        await asyncio.sleep(0.05)
        assert dialer.in_call_with("100000002")
        await button.async_press()
        await hangup
        assert client_calls == [(BACK,)]
        assert [r.split(" ", 1)[0] for r in gateway.requests] == ["BYE"]

    asyncio.run(scenario())


def test_invite_route_message_is_addressed_for_tls_whatever_the_invite_transport():
    client = sip_client.SIPClient(
        host="192.0.2.10",
        username="synthetic-user",
        password="synthetic-password",
        domain="example.invalid",
        doors=[FRONT, BACK],
        invite_transport="tcp",
    )
    assert client.invite_route_message(BACK).target_uri.endswith(";transport=tls")


INFO_BODY = "Signal=12#\r\nDuration=250"


def test_unlock_info_is_sent_inside_the_dialog_of_the_active_call():
    async def scenario():
        dialer, gateway = _dialer()
        assert await dialer.send_active_info("100000002", INFO_BODY) is True
        assert len(gateway.requests) == 1
        request_line, headers, body = _parse_request(gateway.requests[0])
        assert request_line == "INFO sip:100000002@192.0.2.10:5061 SIP/2.0"
        assert headers["Call-ID"] == "dialog-call"
        assert headers["From"] == (
            "<sip:synthetic-user@example.invalid;transport=tls>;tag=dialog-local"
        )
        assert headers["To"] == "<sip:100000002@example.invalid>;tag=dialog-remote"
        assert headers["CSeq"] == "7 INFO"
        assert headers["Content-Type"] == "application/dtmf-relay"
        assert body == INFO_BODY
        assert dialer._cseq == 8
        assert dialer.in_call_with("100000002")

    asyncio.run(scenario())


def test_unanswered_unlock_info_counts_as_sent():
    async def scenario():
        dialer, gateway = _dialer(scripts=[[]])
        assert (
            await dialer.send_active_info("100000002", INFO_BODY, timeout=0.05)
            is True
        )
        assert len(gateway.requests) == 1

    asyncio.run(scenario())


@pytest.mark.parametrize("status", ["403 Forbidden", "481 No Dialog", "500 Error"])
def test_rejected_unlock_info_fails_after_one_send(status):
    async def scenario():
        dialer, gateway = _dialer(scripts=[[("100 Trying", {}), (status, {})]])
        assert await dialer.send_active_info("100000002", INFO_BODY) is False
        assert len(gateway.requests) == 1

    asyncio.run(scenario())


def test_challenged_unlock_info_is_resent_with_credentials_in_the_dialog():
    async def scenario():
        dialer, gateway = _dialer(
            scripts=[[("401 Unauthorized", {"WWW-Authenticate": CHALLENGE})], OK]
        )
        assert await dialer.send_active_info("100000002", INFO_BODY) is True
        assert len(gateway.requests) == 2
        _, headers, body = _parse_request(gateway.requests[1])
        assert headers["CSeq"] == "8 INFO"
        assert headers["Call-ID"] == "dialog-call"
        assert headers["Authorization"].startswith(
            'Digest username="synthetic-user", realm="gateway", nonce="abc123", '
            'uri="sip:100000002@192.0.2.10:5061", response="'
        )
        assert body == INFO_BODY
        assert dialer._cseq == 9

    asyncio.run(scenario())


def test_unlock_info_write_error_fails_instead_of_raising():
    async def scenario():
        dialer, gateway = _dialer(fail_write=True)
        assert await dialer.send_active_info("100000002", INFO_BODY) is False

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "call_station, asked, closing",
    [
        ("100000002", "100000001", False),
        (None, "100000001", False),
        ("100000001", "100000001", True),
    ],
)
def test_unlock_info_is_not_sent_without_a_call_to_that_station(
    call_station, asked, closing
):
    async def scenario():
        dialer, gateway = _dialer(call_station)
        gateway.closing = closing
        assert await dialer.send_active_info(asked, INFO_BODY) is None
        assert gateway.requests == []

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "door, station, strategy",
    [
        (BACK, "100000002", "hybrid"),
        # A configured code replaces the MESSAGE whatever route the door is on.
        (FRONT, "100000001", "hybrid"),
        (FRONT, "100000001", "fast"),
    ],
)
def test_configured_code_opens_the_door_with_an_info_in_the_active_call(
    button_module, door, station, strategy
):
    client_calls, requests, error = _press(
        button_module,
        door,
        station=station,
        strategy=strategy,
        dtmf_unlock_code="12#",
    )
    assert error is None
    assert client_calls == []
    assert len(requests) == 1
    request_line, headers, body = _parse_request(requests[0])
    assert request_line.startswith("INFO ")
    assert headers["Call-ID"] == "dialog-call"
    assert body == INFO_BODY


def test_each_lock_sends_its_own_code(button_module):
    codes = {"dtmf_unlock_code": "12#", "dtmf_second_lock_code": "34#"}
    _, requests, _ = _press(
        button_module, BACK, station="100000002", second_lock=True, **codes
    )
    assert _parse_request(requests[0])[2] == "Signal=34#\r\nDuration=250"


def test_lock_without_a_code_keeps_the_message_while_the_other_has_one(
    button_module,
):
    client_calls, requests, error = _press(
        button_module,
        BACK,
        station="100000002",
        second_lock=True,
        dtmf_unlock_code="12#",
    )
    assert error is None
    assert client_calls == []
    request_line, _, body = _parse_request(requests[0])
    assert request_line.startswith("MESSAGE ")
    assert body == "a"


def test_rejected_info_in_the_active_call_raises_without_a_second_invite(
    button_module,
):
    client_calls, requests, error = _press(
        button_module,
        BACK,
        station="100000002",
        scripts=[[("403 Forbidden", {})]],
        dtmf_unlock_code="12#",
    )
    assert "Failed to unlock door: Back" in str(error)
    assert client_calls == []
    assert len(requests) == 1


@pytest.mark.parametrize(
    "station, with_dialer",
    [(None, True), ("100000001", True), ("100000002", False)],
)
def test_configured_code_without_a_call_to_the_station_places_its_own_call(
    button_module, station, with_dialer
):
    client_calls, requests, error = _press(
        button_module,
        BACK,
        station=station,
        with_dialer=with_dialer,
        dtmf_unlock_code="12#",
    )
    assert error is None
    assert client_calls == [(BACK,)]
    assert requests == []


class _ScriptedSocket:
    """Gateway stand-in for the unlock client's own blocking connection."""

    def __init__(self, info_responses) -> None:
        self._info_responses = list(info_responses)
        self._pending = b""
        self.requests: list[tuple[str, dict[str, str], str]] = []

        self._timeout = 3.0

    def gettimeout(self):
        return self._timeout

    def settimeout(self, timeout) -> None:
        self._timeout = timeout

    def close(self) -> None:
        return None

    def _reply(self, headers, status, extra=()) -> None:
        lines = [
            f"SIP/2.0 {status}",
            f"Call-ID: {headers['Call-ID']}",
            f"CSeq: {headers['CSeq']}",
            f"To: {headers['To']};tag=remote",
            *extra,
            "Content-Length: 0",
        ]
        self._pending += ("\r\n".join(lines) + "\r\n\r\n").encode()

    def sendall(self, data: bytes) -> None:
        request_line, headers, body = _parse_request(data.decode())
        self.requests.append((request_line, headers, body))
        method = request_line.split(" ", 1)[0]
        if method == "INVITE":
            self._reply(
                headers, "200 OK", ["Contact: <sip:100000002@192.0.2.10:5061>"]
            )
        elif method == "INFO":
            if self._info_responses:
                status, extra = self._info_responses.pop(0)
                self._reply(headers, status, extra)
        elif method == "BYE":
            self._reply(headers, "200 OK")

    def recv(self, _size: int) -> bytes:
        if not self._pending:
            raise TimeoutError("synthetic timeout")
        data, self._pending = self._pending, b""
        return data


@pytest.mark.parametrize(
    "strategy, transport, result",
    [
        ("hybrid", "tcp", "200 OK"),
        ("standard", "tls", "200 OK"),
        ("hybrid", "tcp", "403 Forbidden"),
    ],
)
def test_unlock_after_answering_an_incoming_non_default_station(
    button_module, monkeypatch, strategy, transport, result
):
    class Gateway(_ScriptedSocket):
        def sendall(self, data):
            line, headers, body = _parse_request(data.decode())
            self.requests.append((line, headers, body))
            method = line.split()[0]
            if method == "REGISTER":
                self._reply(headers, "200 OK")
            elif method == "INVITE":
                self._reply(headers, "486 Busy Here")
            elif method == "MESSAGE":
                self._reply(headers, result)

    sock = Gateway([])
    monkeypatch.setattr(sip_client, "_build_socket", lambda *_: (sock, "192.0.2.20", 40000))
    monkeypatch.setattr(sip_client, "_guess_media_ip", lambda *_: "192.0.2.20")

    async def executor(function, *args):
        return function(*args)

    async def scenario():
        station = BACK["station_id"]
        listener, writer = _ringing_listener(station)
        pickup = asyncio.create_task(listener.accept_pending_call(
            station_id=station, media_ip="192.0.2.2", audio_port=40000, video_port=40002,
        ))
        await asyncio.sleep(0)
        await listener._dispatch(_ring("ACK", station), writer, "192.0.2.2", 5061)
        assert (await pickup).answered

        client = _client(strategy=strategy, fast_transport=transport)
        button = button_module.ABBWelcomeDoorButton(client, BACK, "gateway", "entry", {})
        button.hass = types.SimpleNamespace(
            data={const.DOMAIN: {"entry": {"sip_listener": listener}}},
            async_add_executor_job=executor,
        )
        if result == "200 OK":
            await button.async_press()
        else:
            with pytest.raises(button_module.HomeAssistantError, match="Failed to unlock"):
                await button.async_press()
        assert [line.split()[0] for line, _, _ in sock.requests] == ["REGISTER", "MESSAGE"]
        line, headers, body = sock.requests[-1]
        target = BACK_TARGET if transport == "tls" else BACK["address"]
        assert (line, headers["To"], body) == (f"MESSAGE {target} SIP/2.0", f"<{target}>", "1")
        assert listener.has_call_with_station(station)

    asyncio.run(scenario())


def _short_call(monkeypatch, sock):
    monkeypatch.setattr(
        sip_client, "_build_socket", lambda *_args: (sock, "192.0.2.20", 40000)
    )
    monkeypatch.setattr(sip_client, "_guess_media_ip", lambda *_args: "192.0.2.20")
    monkeypatch.setattr(sip_client, "_register_client", lambda *_args: None)
    return _client(strategy="standard").unlock_door(BACK)


def test_video_bind_failure_releases_both_media_sockets(monkeypatch):
    audio, video = Mock(), Mock()
    video.bind.side_effect = OSError("no video port")
    monkeypatch.setattr(sip_client.socket, "socket", Mock(side_effect=[audio, video]))
    gateway = _ScriptedSocket([])
    assert not _short_call(monkeypatch, gateway)
    audio.close.assert_called_once_with()
    video.close.assert_called_once_with()
    assert not gateway.requests


@pytest.mark.parametrize("foreign", [{"Call-ID": "other"}, {"CSeq": "2 INVITE"}])
def test_unrelated_success_never_starts_an_unlock(monkeypatch, foreign):
    class Gateway(_ScriptedSocket):
        def sendall(self, data):
            line, headers, body = _parse_request(data.decode())
            self.requests.append((line, headers, body))
            if line.startswith("INVITE "):
                self._reply({**headers, **foreign}, "200 OK")
                self._reply(headers, "486 Busy Here")
            elif line.startswith(("MESSAGE ", "BYE ")):
                self._reply(headers, "200 OK")

    sock = Gateway([])
    assert not _short_call(monkeypatch, sock)
    (invite, original, _), (ack, reply, _) = sock.requests
    assert ack == invite.replace("INVITE ", "ACK ")
    assert reply["Via"] == original["Via"]
    assert reply["To"] == original["To"] + ";tag=remote"


@pytest.mark.parametrize("answer_at", ["message", "cancel", "never"])
def test_early_unlock_finishes_the_invite_once(monkeypatch, answer_at):
    class Gateway(_ScriptedSocket):
        def sendall(self, data):
            line, headers, body = _parse_request(data.decode())
            self.requests.append((line, headers, body))
            invite = self.requests[0][1]
            method = line.split()[0]
            if method == "INVITE":
                self._reply(headers, "183 Session Progress")
            if method.lower() == answer_at:
                self._reply(invite, "200 OK", ["Contact: <sip:door@192.0.2.10:5061>"])
            if method in ("MESSAGE", "CANCEL", "BYE"):
                self._reply(headers, "200 OK")
            if method == "CANCEL" and answer_at == "never":
                self._reply(invite, "487 Request Terminated")

    sock = Gateway([])
    assert _short_call(monkeypatch, sock)
    methods = [line.split()[0] for line, _, _ in sock.requests]
    assert methods == ["INVITE", "MESSAGE"] + {
        "message": ["ACK", "BYE"],
        "cancel": ["CANCEL", "ACK", "BYE"],
        "never": ["CANCEL", "ACK"],
    }[answer_at]
    invite = sock.requests[0][1]
    if "CANCEL" in methods:
        cancel = sock.requests[methods.index("CANCEL")][1]
        assert cancel["To"] == invite["To"]
        assert cancel["Via"] == invite["Via"]
    ack, headers, _ = sock.requests[methods.index("ACK")]
    assert headers["CSeq"] == "1 ACK"
    if answer_at == "never":
        assert headers["Via"] == invite["Via"]
    else:
        assert headers["Via"] != invite["Via"]
        assert ack == "ACK sip:door@192.0.2.10:5061 SIP/2.0"
        assert sock.requests[-1][0] == "BYE sip:door@192.0.2.10:5061 SIP/2.0"


def test_short_call_handles_challenge_after_provisional_and_matches_retry(monkeypatch):
    class Gateway(_ScriptedSocket):
        def sendall(self, data):
            line, headers, body = _parse_request(data.decode())
            self.requests.append((line, headers, body))
            if headers["CSeq"] == "1 INVITE":
                self._reply(headers, "100 Trying")
                self._reply(headers, "407 Proxy Auth", [f"Proxy-Authenticate: {CHALLENGE}"])
            elif headers["CSeq"] == "2 INVITE":
                self._reply(self.requests[0][1], "486 Busy Here")
                self._reply(headers, "200 OK")
            elif line.startswith(("MESSAGE ", "BYE ")):
                self._reply(headers, "200 OK")

    sock = Gateway([])
    assert _short_call(monkeypatch, sock)
    assert [headers["CSeq"] for _, headers, _ in sock.requests] == [
        "1 INVITE", "1 ACK", "2 INVITE", "2 ACK", "1 MESSAGE", "3 BYE"
    ]


def test_short_call_returns_via_the_proxy_but_the_plain_message_is_independent(monkeypatch):
    routes = {}

    class Gateway(_ScriptedSocket):
        def sendall(self, data):
            line, headers, body = _parse_request(data.decode())
            self.requests.append((line, headers, body))
            routes[line.split()[0]] = [
                value for value in data.decode().splitlines() if value.startswith("Route: ")
            ]
            if line.startswith("INVITE "):
                self._reply(headers, "200 OK", [
                    "Record-Route: <sip:first.invalid;lr>, <sip:second.invalid;lr>",
                    "Contact: <sip:station@example.invalid>",
                ])
            elif line.startswith(("MESSAGE ", "BYE ")):
                self._reply(headers, "200 OK")

    sock = Gateway([])
    assert _short_call(monkeypatch, sock)
    assert routes["ACK"] == routes["BYE"] == [
        "Route: <sip:second.invalid;lr>", "Route: <sip:first.invalid;lr>",
    ]
    assert routes["MESSAGE"] == []


def _unlock_over_own_call(monkeypatch, info_responses, **codes):
    sock = _ScriptedSocket(info_responses)
    monkeypatch.setattr(
        sip_client, "_build_socket", lambda *_args: (sock, "192.0.2.20", 40000)
    )
    monkeypatch.setattr(sip_client, "_guess_media_ip", lambda *_args: "192.0.2.20")
    monkeypatch.setattr(sip_client, "_register_client", lambda *_args: None)
    client = _client(strategy="fast", **codes)
    return client.unlock_door(BACK), sock.requests


@pytest.mark.parametrize(
    "info_responses, info_cseqs, bye_cseq, unlocked",
    [
        # The outdoor station switches the relay without answering the INFO.
        ([], ["2 INFO"], "4 BYE", True),
        ([("200 OK", [])], ["2 INFO"], "4 BYE", True),
        ([("403 Forbidden", [])], ["2 INFO"], "4 BYE", False),
        (
            [
                ("401 Unauthorized", [f"WWW-Authenticate: {CHALLENGE}"]),
                ("200 OK", []),
            ],
            ["2 INFO", "3 INFO"],
            "4 BYE",
            True,
        ),
    ],
)
def test_configured_code_is_sent_as_an_info_inside_the_clients_own_call(
    monkeypatch, info_responses, info_cseqs, bye_cseq, unlocked
):
    result, requests = _unlock_over_own_call(
        monkeypatch, info_responses, dtmf_unlock_code="12#"
    )
    assert result is unlocked
    methods = [line.split(" ", 1)[0] for line, _, _ in requests]
    assert methods == ["INVITE", "ACK", *["INFO"] * len(info_cseqs), "BYE"]
    invite, info, bye = requests[0][1], requests[2], requests[-1][1]
    assert info[0] == "INFO sip:100000002@192.0.2.10:5061 SIP/2.0"
    assert info[1]["Call-ID"] == invite["Call-ID"]
    assert info[1]["From"] == invite["From"]
    assert info[1]["To"].endswith(";tag=remote")
    assert info[1]["Content-Type"] == "application/dtmf-relay"
    assert info[2] == INFO_BODY
    assert [r[1]["CSeq"] for r in requests[2:-1]] == info_cseqs
    assert bye["CSeq"] == bye_cseq


def test_client_without_a_code_keeps_the_selected_strategy(monkeypatch):
    calls = []
    client = _client(strategy="fast", dtmf_second_lock_code="34#")
    monkeypatch.setattr(
        client,
        "_unlock_fast",
        lambda door, _timeout: calls.append(door.station_id) or True,
    )
    assert client.unlock_door(BACK) is True
    assert calls == ["100000002"]


@pytest.mark.parametrize("strategy", ["hybrid", "standard"])
def test_force_fast_sends_the_message_whatever_the_strategy(monkeypatch, strategy):
    fast, invite = [], []
    client = _client(strategy=strategy)
    monkeypatch.setattr(
        client,
        "_unlock_fast",
        lambda door, _timeout: fast.append(door.station_id) or True,
    )
    monkeypatch.setattr(
        client, "_unlock_via_invite", lambda *args: invite.append(args) or True
    )
    assert client.unlock_door(BACK, force_fast=True) is True
    assert fast == ["100000002"]
    assert invite == []


def test_force_fast_keeps_a_configured_dtmf_code_on_its_own_call(monkeypatch):
    fast, invite = [], []
    client = _client(strategy="hybrid", dtmf_unlock_code="12#")
    monkeypatch.setattr(
        client, "_unlock_fast", lambda door, _timeout: fast.append(door) or True
    )
    monkeypatch.setattr(
        client,
        "_unlock_via_invite",
        lambda door, *_rest: invite.append(door.station_id) or True,
    )
    assert client.unlock_door(BACK, force_fast=True) is True
    assert fast == []
    assert invite == ["100000002"]
