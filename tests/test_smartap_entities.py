"""The Home Assistant side of the Smart Access Point profile.

Setup must not leave the MQTT thread behind when it fails, an entry without a
SIP account stays out of the shared SIP data, and a SIP ring reaches the
camera and the intercom card under the names they read.
"""

from __future__ import annotations

import __future__

import ast
import asyncio
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

from test_talk_audio_file import _load_submodule

_INIT = (
    Path(__file__).resolve().parent.parent
    / "custom_components" / "abb_welcome" / "__init__.py"
)

_SERIAL = "101807A7F04AAA0"
_ENTRY_ID = "smartap-entry"
_CONFIG = {
    "data": {
        "desap": {"version": "V6.68"},
        "devicelist": [
            {
                "serialNumber": _SERIAL,
                "displayName": "Front door",
                "channels": [
                    {"i": 1, "functionId": 245, "outputs": [{"i": 0, "value": 0}]},
                    {"i": 2, "functionId": "101"},
                ],
            }
        ],
    }
}


def _stub(name: str, **attrs) -> None:
    """Add what the shared stubs lack, without replacing what they have."""
    module = sys.modules.get(name)
    if module is None:
        module = types.ModuleType(name)
        sys.modules[name] = module
    for attr, value in attrs.items():
        if not hasattr(module, attr):
            setattr(module, attr, value)


def _load_entities():
    _load_submodule("smartap")  # installs the shared stubs
    kinds = types.SimpleNamespace(
        LOCK="lock", OCCUPANCY="occupancy", DOORBELL="doorbell",
        CONNECTIVITY="connectivity",
    )
    _stub(
        "homeassistant.components.binary_sensor",
        BinarySensorDeviceClass=kinds,
        BinarySensorEntity=type("BinarySensorEntity", (), {}),
    )
    _stub("homeassistant.components.button", ButtonEntity=type("ButtonEntity", (), {}))
    _stub(
        "homeassistant.components.event",
        EventDeviceClass=kinds,
        EventEntity=type("EventEntity", (), {}),
    )
    _stub("homeassistant.const", EntityCategory=types.SimpleNamespace(
        DIAGNOSTIC="diagnostic"
    ), Platform=types.SimpleNamespace(
        BINARY_SENSOR="binary_sensor", BUTTON="button", CAMERA="camera", EVENT="event"
    ))
    _stub(
        "homeassistant.exceptions",
        ConfigEntryAuthFailed=type("ConfigEntryAuthFailed", (Exception,), {}),
        ConfigEntryNotReady=type("ConfigEntryNotReady", (Exception,), {}),
    )
    _stub(
        "homeassistant.helpers.event",
        async_call_later=lambda *args: (lambda: None),
        async_track_time_interval=lambda *args: (lambda: None),
    )
    _stub("homeassistant.helpers.start", async_at_start=lambda *args: (lambda: None))
    _stub(
        "homeassistant.helpers.issue_registry",
        IssueSeverity=types.SimpleNamespace(ERROR="error"),
        async_create_issue=lambda *args, **kwargs: None,
        async_delete_issue=lambda *args, **kwargs: None,
    )
    _stub(
        "homeassistant.helpers",
        issue_registry=sys.modules["homeassistant.helpers.issue_registry"],
    )
    return _load_submodule("smartap_entities")


entities = _load_entities()
smartap = _load_submodule("smartap")
streaming_state = _load_submodule("streaming_state")
door_call = _load_submodule("door_call")
DOMAIN = entities.DOMAIN
_EXC = sys.modules["homeassistant.exceptions"]


def _station():
    (station,) = smartap.outdoor_stations(_CONFIG)
    return station


class _FakeClient:
    """Stands in for the paho client; ``on_start`` plays the Smart AP."""

    on_start = staticmethod(lambda client: None)

    def __init__(self, host, port, username, password, **callbacks) -> None:
        self.callbacks = callbacks
        self.connected = True
        self.stopped = False
        self.heartbeats = 0
        type(self).last = self

    def start(self) -> None:
        type(self).on_start(self)

    def stop(self) -> None:
        self.stopped = True

    def heartbeat(self) -> None:
        self.heartbeats += 1


class _Hass:
    def __init__(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.data: dict = {}
        self.executor_jobs: list = []
        self.config_entries = types.SimpleNamespace(
            async_forward_entry_setups=mock.AsyncMock(),
            async_unload_platforms=mock.AsyncMock(return_value=True),
        )

    def async_add_executor_job(self, func, *args):
        self.executor_jobs.append(func)
        future = self.loop.create_future()
        future.set_result(func(*args))
        return future

    def async_create_background_task(self, coro, name=None):
        coro.close()
        return mock.Mock(done=lambda: True)


def _entry(data=None, options=None):
    return types.SimpleNamespace(
        entry_id=_ENTRY_ID,
        data={
            "gateway_ip": "192.0.2.20",
            "smartap_username": "apiuser",
            "smartap_password": "secret",
            "gateway_uuid": "SMARTAP-1",
            **(data or {}),
        },
        options=options or {},
        title="Smart Access Point (192.0.2.20)",
        async_start_reauth=mock.Mock(),
        async_on_unload=lambda unsub: None,
        add_update_listener=lambda listener: (lambda: None),
    )


class TestSetup(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.enterContext(mock.patch.object(entities, "SmartApClient", _FakeClient))
        self.start_sip = self.enterContext(
            mock.patch.object(entities, "_async_start_sip")
        )
        self.addCleanup(setattr, _FakeClient, "on_start", staticmethod(lambda client: None))

    def _answer(self, client) -> None:
        client.callbacks["on_config"](_CONFIG)

    async def test_an_entry_without_sip_stays_out_of_the_shared_sip_data(self) -> None:
        _FakeClient.on_start = staticmethod(self._answer)
        hass = _Hass()
        entry = _entry()

        self.assertTrue(await entities.async_setup_smartap_entry(hass, entry))

        self.assertEqual([s.serial for s in entry.runtime_data.stations], [_SERIAL])
        self.assertNotIn(_ENTRY_ID, hass.data.get(DOMAIN, {}))
        self.start_sip.assert_not_called()
        # Unloading must not create the bucket it has nothing to remove from.
        self.assertTrue(await entities.async_unload_smartap_entry(hass, entry))
        self.assertNotIn(_ENTRY_ID, hass.data.get(DOMAIN, {}))

    async def test_clearing_the_account_in_the_options_turns_sip_off(self) -> None:
        _FakeClient.on_start = staticmethod(self._answer)
        account = {"smartap_sip_username": "0010102", "smartap_sip_password": "pw"}

        hass = _Hass()
        await entities.async_setup_smartap_entry(hass, _entry(account))
        self.assertEqual(self.start_sip.call_args.args[3:], ("0010102", "pw"))
        self.assertIn(_ENTRY_ID, hass.data[DOMAIN])

        self.start_sip.reset_mock()
        hass = _Hass()
        cleared = {"smartap_sip_username": "", "smartap_sip_password": ""}
        await entities.async_setup_smartap_entry(hass, _entry(account, cleared))
        self.start_sip.assert_not_called()
        self.assertNotIn(_ENTRY_ID, hass.data.get(DOMAIN, {}))

    async def test_a_rejected_password_fails_at_once_and_asks_for_a_new_one(self) -> None:
        _FakeClient.on_start = staticmethod(
            lambda client: client.callbacks["on_refused"](True)
        )
        # Home Assistant starts the reauth flow for this exception.
        with self.assertRaises(_EXC.ConfigEntryAuthFailed):
            await entities.async_setup_smartap_entry(_Hass(), _entry())
        self.assertTrue(_FakeClient.last.stopped)

    async def test_a_password_changed_while_running_asks_once_and_stops_logging_in(self) -> None:
        _FakeClient.on_start = staticmethod(self._answer)
        hass = _Hass()
        entry = _entry()
        await entities.async_setup_smartap_entry(hass, entry)
        client = _FakeClient.last

        # Another refusal, such as too many clients, is paho's to retry.
        client.callbacks["on_refused"](False)
        await asyncio.sleep(0)
        entry.async_start_reauth.assert_not_called()
        self.assertFalse(client.stopped)

        client.callbacks["on_refused"](True)
        await asyncio.sleep(0)
        entry.async_start_reauth.assert_called_once_with(hass)
        self.assertTrue(client.stopped)

    async def test_another_refusal_and_silence_are_retried(self) -> None:
        _FakeClient.on_start = staticmethod(
            lambda client: client.callbacks["on_refused"](False)
        )
        with self.assertRaises(_EXC.ConfigEntryNotReady):
            await entities.async_setup_smartap_entry(_Hass(), _entry())
        self.assertTrue(_FakeClient.last.stopped)

        _FakeClient.on_start = staticmethod(lambda client: None)
        with (
            mock.patch.object(entities, "FIRST_CONFIG_TIMEOUT", 0.01),
            self.assertRaises(_EXC.ConfigEntryNotReady),
        ):
            await entities.async_setup_smartap_entry(_Hass(), _entry())
        self.assertTrue(_FakeClient.last.stopped)

    async def test_a_cancelled_setup_stops_the_mqtt_thread(self) -> None:
        task = asyncio.ensure_future(
            entities.async_setup_smartap_entry(_Hass(), _entry())
        )
        await asyncio.sleep(0.01)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(_FakeClient.last.stopped)

    async def test_the_heartbeat_is_sent_from_the_executor(self) -> None:
        _FakeClient.on_start = staticmethod(self._answer)
        hass = _Hass()
        with mock.patch.object(entities, "async_track_time_interval") as track:
            await entities.async_setup_smartap_entry(hass, _entry())
        heartbeat = track.call_args.args[1]
        hass.executor_jobs.clear()

        heartbeat(None)

        self.assertEqual(hass.executor_jobs, [_FakeClient.last.heartbeat])
        self.assertEqual(_FakeClient.last.heartbeats, 1)


class TestEntryPoints(unittest.IsolatedAsyncioTestCase):
    """``__init__`` hands a Smart AP entry over before its gateway setup."""

    def setUp(self) -> None:
        # __init__ itself needs all of Home Assistant; run its two functions.
        wanted = ("async_setup_entry", "async_unload_entry")
        nodes = [
            node
            for node in ast.parse(_INIT.read_text(encoding="utf-8")).body
            if isinstance(node, ast.AsyncFunctionDef) and node.name in wanted
        ]
        self.calls: list = []
        self.namespace = {
            "__package__": "abb_welcome",
            "gateway_capabilities": lambda data: None,
            "gateway_profile": lambda data: data["gateway_profile"],
            "GATEWAY_PROFILE_SMARTAP_LOCAL": smartap.SMARTAP_PROFILE,
            "_async_register_services": lambda hass: self.calls.append("services"),
            "async_register_frontend": self._record("register_frontend"),
            "async_unregister_frontend": self._record("unregister_frontend"),
        }
        exec(
            compile(
                ast.Module(body=nodes, type_ignores=[]), str(_INIT), "exec",
                flags=__future__.annotations.compiler_flag,
            ),
            self.namespace,
        )
        self.entry = types.SimpleNamespace(
            entry_id=_ENTRY_ID, data={"gateway_profile": smartap.SMARTAP_PROFILE}
        )

    def _record(self, name):
        async def call(hass, entry_id):
            self.calls.append((name, entry_id))

        return call

    async def test_a_smartap_only_install_gets_the_card_and_the_services(self) -> None:
        with mock.patch.object(
            entities, "async_setup_smartap_entry", mock.AsyncMock(return_value=True)
        ):
            self.assertTrue(await self.namespace["async_setup_entry"](None, self.entry))
        self.assertEqual(self.calls, ["services", ("register_frontend", _ENTRY_ID)])

    async def test_unloading_gives_the_card_registration_back(self) -> None:
        with mock.patch.object(
            entities, "async_unload_smartap_entry", mock.AsyncMock(return_value=True)
        ):
            self.assertTrue(await self.namespace["async_unload_entry"](None, self.entry))
        self.assertEqual(self.calls, [("unregister_frontend", _ENTRY_ID)])

        self.calls.clear()
        with mock.patch.object(
            entities, "async_unload_smartap_entry", mock.AsyncMock(return_value=False)
        ):
            self.assertFalse(await self.namespace["async_unload_entry"](None, self.entry))
        self.assertEqual(self.calls, [])


class TestSipRing(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        sip_listener = _load_submodule("sip_listener")
        self.listener = self.enterContext(mock.patch.object(sip_listener, "SipListener"))
        self.sent: list[tuple] = []
        self.enterContext(mock.patch.object(
            entities, "async_dispatcher_send", lambda hass, *args: self.sent.append(args)
        ))
        self.hass = _Hass()
        self.hass.data[DOMAIN] = {_ENTRY_ID: {}}
        self.door = types.SimpleNamespace(station_id="")
        runtime = entities.SmartApRuntime(client=None, stations=[_station()])
        runtime.camera_door = self.door
        entities._async_start_sip(self.hass, _entry(), runtime, "0010102", "pw")
        self.callbacks = self.listener.call_args.kwargs
        self.addCleanup(streaming_state.disarm, self.hass, _ENTRY_ID)

    async def test_a_ring_opens_the_camera_for_the_calling_account(self) -> None:
        self.callbacks["on_ring"](
            types.SimpleNamespace(caller_user="0010101", call_id="call-1")
        )

        self.assertEqual(self.door.station_id, "0010101")
        self.assertTrue(
            streaming_state.is_stream_allowed(self.hass, _ENTRY_ID, "0010101")
        )
        self.assertEqual(self.sent, [
            (
                entities.signal_sip_ring(_ENTRY_ID),
                _SERIAL,
                {"caller_user": "0010101", "call_id": "call-1"},
            ),
            # The ring-only camera follows door calls through this signal.
            (door_call.signal_door_call(_ENTRY_ID),),
        ])

    async def test_the_end_of_the_ring_closes_the_window_and_is_passed_on(self) -> None:
        self.callbacks["on_ring"](
            types.SimpleNamespace(caller_user="0010101", call_id="call-1")
        )
        self.sent.clear()

        self.callbacks["on_ring_end"]("call-1", "cancelled")

        self.assertFalse(
            streaming_state.is_stream_allowed(self.hass, _ENTRY_ID, "0010101")
        )
        self.assertEqual(
            self.sent,
            [(entities.signal_sip_ring_end(_ENTRY_ID), "call-1", "cancelled")],
        )


class TestSipServer(unittest.IsolatedAsyncioTestCase):
    async def test_the_listener_registers_on_the_configured_sip_server(self) -> None:
        sip_listener = _load_submodule("sip_listener")
        pbx = {"smartap_sip_host": "192.0.2.30", "smartap_sip_port": 5070}
        for options, host, port in (({}, "192.0.2.20", 5060), (pbx, "192.0.2.30", 5070)):
            hass = _Hass()
            hass.data[DOMAIN] = {_ENTRY_ID: {}}
            runtime = entities.SmartApRuntime(client=None, stations=[_station()])
            with mock.patch.object(sip_listener, "SipListener") as listener:
                entities._async_start_sip(
                    hass, _entry(options=options), runtime, "0010102", "pw"
                )
            self.assertEqual(listener.call_args.args, (host, "0010102", "pw", host))
            self.assertEqual(listener.call_args.kwargs["port"], port)
            self.assertEqual(listener.call_args.kwargs["transport"], "tcp")


class TestSipAccountRejected(unittest.IsolatedAsyncioTestCase):
    async def test_a_rejected_sip_account_raises_a_repair_and_unload_clears_it(self) -> None:
        sip_listener = _load_submodule("sip_listener")
        hass = _Hass()
        hass.data[DOMAIN] = {_ENTRY_ID: {}}
        entry = _entry()
        runtime = entities.SmartApRuntime(client=None, stations=[_station()])
        with (
            mock.patch.object(sip_listener, "SipListener") as listener,
            mock.patch.object(entities.ir, "async_create_issue") as create,
            mock.patch.object(entities.ir, "async_delete_issue") as delete,
        ):
            entities._async_start_sip(hass, entry, runtime, "0010102", "wrong")
            listener.call_args.kwargs["on_auth_rejected"]()
            await entities.async_unload_smartap_entry(hass, entry)

        issue_id = f"smartap_sip_auth_{_ENTRY_ID}"
        self.assertEqual(create.call_args.args, (hass, DOMAIN, issue_id))
        self.assertEqual(create.call_args.kwargs["translation_key"], "smartap_sip_auth")
        self.assertEqual(
            create.call_args.kwargs["translation_placeholders"],
            {"entry": "Smart Access Point (192.0.2.20)", "account": "0010102"},
        )
        delete.assert_called_once_with(hass, DOMAIN, issue_id)
        # The repair says rings then come from the local API again.
        self.assertTrue(runtime.sip_auth_rejected)


class TestListenerStopsOnRejectedAccount(unittest.IsolatedAsyncioTestCase):
    """A server may lock an account that keeps failing its login."""

    def setUp(self) -> None:
        self.sip_listener = _load_submodule("sip_listener")
        self.enterContext(
            mock.patch.object(self.sip_listener, "RECONNECT_BACKOFF", (0.001,))
        )

    def _listener(self, error, **kwargs):
        listener = self.sip_listener.SipListener(
            "192.0.2.20", "0010102", "pw", "192.0.2.20", transport="tcp", **kwargs
        )
        attempts: list[int] = []

        async def register() -> None:
            attempts.append(1)
            if len(attempts) >= 3:
                listener._stop_event.set()
            raise error

        listener._connect_register_and_read = register
        return listener, attempts

    async def test_with_the_callback_a_rejection_ends_the_listener(self) -> None:
        for code in (401, 403, 407):
            rejected = mock.Mock()
            listener, attempts = self._listener(
                self.sip_listener.RegisterRejectedError(code), on_auth_rejected=rejected
            )
            await asyncio.wait_for(listener._main_loop(), 1)
            self.assertEqual(len(attempts), 1)
            rejected.assert_called_once_with()

    async def test_other_failures_and_other_profiles_keep_retrying(self) -> None:
        rejected = mock.Mock()
        for error, kwargs in (
            (self.sip_listener.RegisterRejectedError(503), {"on_auth_rejected": rejected}),
            (ConnectionResetError(), {"on_auth_rejected": rejected}),
            # Without the callback nothing changes for the gateway profiles.
            (self.sip_listener.RegisterRejectedError(403), {}),
        ):
            listener, attempts = self._listener(error, **kwargs)
            await asyncio.wait_for(listener._main_loop(), 1)
            self.assertEqual(len(attempts), 3)
        rejected.assert_not_called()


class TestRingingSensor(unittest.TestCase):
    def setUp(self) -> None:
        entry = _entry()
        entry.runtime_data = types.SimpleNamespace(
            connected=True,
            stations=[_station()],
            sip_listener=object(),
            sip_auth_rejected=False,
        )
        self.sensor = entities.SmartApRingingSensor(entry, _station())
        self.sensor.hass = object()
        self.enterContext(mock.patch.object(
            entities.SmartApRingingSensor, "async_write_ha_state", create=True
        ))
        self.enterContext(mock.patch.object(entities, "async_call_later"))

    def test_a_sip_ring_carries_what_the_intercom_card_matches(self) -> None:
        self.sensor._handle_sip_ring(
            _SERIAL, {"caller_user": "0010101", "call_id": "call-1"}
        )

        self.assertTrue(self.sensor._attr_is_on)
        self.assertEqual(self.sensor.extra_state_attributes, {
            "caller_user": "0010101",
            "call_id": "call-1",
            "source": "smartap_sip",
            "ring_status": "ringing",
        })

    def test_the_ring_status_follows_the_end_of_its_own_call_only(self) -> None:
        self.sensor._handle_sip_ring(
            _SERIAL, {"caller_user": "0010101", "call_id": "call-2"}
        )

        self.sensor._handle_sip_ring_end("call-1", "cancelled")
        self.assertEqual(self.sensor.extra_state_attributes["ring_status"], "ringing")

        self.sensor._handle_sip_ring_end("call-2", "cancelled")
        self.assertEqual(self.sensor.extra_state_attributes["ring_status"], "cancelled")

    def test_a_ring_of_another_station_is_ignored(self) -> None:
        self.sensor._handle_sip_ring("other", {"caller_user": "x", "call_id": "c"})
        self.assertEqual(self.sensor.extra_state_attributes, {})

    def test_the_api_report_after_a_call_has_no_ring_status(self) -> None:
        self.sensor._runtime.sip_listener = None
        self.sensor._handle_updates(
            [(_station().call_path, {"status": 0, "block": 1, "floor": 1, "room": 1})]
        )
        self.assertEqual(
            self.sensor.extra_state_attributes["source"], "smartap_local_api"
        )
        self.assertNotIn("ring_status", self.sensor.extra_state_attributes)

    def test_the_api_report_is_the_ring_again_once_sip_is_rejected(self) -> None:
        report = [(_station().call_path, {"status": 0, "block": 1, "floor": 1, "room": 1})]
        self.sensor._handle_updates(report)
        self.assertEqual(self.sensor.extra_state_attributes, {})

        self.sensor._runtime.sip_auth_rejected = True
        self.sensor._handle_updates(report)
        self.assertEqual(
            self.sensor.extra_state_attributes["source"], "smartap_local_api"
        )


class TestRingInProgressSensor(unittest.TestCase):
    def setUp(self) -> None:
        self.entry = _entry()
        self.entry.runtime_data = types.SimpleNamespace(
            connected=True, stations=[_station()], sip_listener=object(), firmware=""
        )
        self.sensor = entities.SmartApRingInProgressSensor(self.entry, _station())
        self.sensor.hass = object()
        self.enterContext(mock.patch.object(
            entities.SmartApRingInProgressSensor, "async_write_ha_state", create=True
        ))

    def _added(self) -> list:
        added: list = []
        asyncio.run(entities.async_setup_smartap_binary_sensors(
            object(), self.entry, added.extend
        ))
        return [type(entity).__name__ for entity in added]

    def test_it_stays_on_until_its_own_call_ends(self) -> None:
        self.sensor._handle_sip_ring(
            _SERIAL, {"caller_user": "0010101", "call_id": "call-2"}
        )
        self.assertTrue(self.sensor._attr_is_on)
        self.assertEqual(self.sensor.extra_state_attributes["ring_status"], "ringing")

        self.sensor._handle_sip_ring_end("call-1", "cancelled")
        self.assertTrue(self.sensor._attr_is_on)

        self.sensor._handle_sip_ring_end("call-2", "cancelled")
        self.assertFalse(self.sensor._attr_is_on)
        self.assertEqual(self.sensor.extra_state_attributes, {
            "caller_user": "0010101",
            "call_id": "call-2",
            "ring_status": "cancelled",
        })

    def test_the_api_report_after_a_call_does_not_turn_it_on(self) -> None:
        self.sensor._ring({"status": 0}, "smartap_local_api")
        self.assertFalse(self.sensor._attr_is_on)
        self.assertEqual(self.sensor.extra_state_attributes, {})

    def test_its_unique_id_does_not_look_like_the_cards_ring_sensor(self) -> None:
        self.assertFalse(self.sensor._attr_unique_id.endswith("_ringing"))

    def test_only_an_entry_with_sip_gets_it(self) -> None:
        self.assertIn("SmartApRingInProgressSensor", self._added())
        self.entry.runtime_data.sip_listener = None
        self.assertNotIn("SmartApRingInProgressSensor", self._added())

    def test_multi_station_entry_omits_ring_in_progress_sensor(self) -> None:
        self.entry.runtime_data.stations = [_station(), _station()]
        self.assertNotIn("SmartApRingInProgressSensor", self._added())


class TestConnectionSensors(unittest.IsolatedAsyncioTestCase):
    async def _sensors(self, runtime) -> dict:
        entry = _entry()
        entry.runtime_data = runtime
        added: list = []
        await entities.async_setup_smartap_binary_sensors(object(), entry, added.extend)
        return {type(entity).__name__: entity for entity in added}

    async def test_each_shows_its_own_connection_and_stays_available(self) -> None:
        listener = types.SimpleNamespace(state="connecting")
        runtime = entities.SmartApRuntime(
            client=None, stations=[_station()], connected=True, sip_listener=listener
        )
        sensors = await self._sensors(runtime)
        api = sensors["SmartApApiConnectionSensor"]
        sip = sensors["SmartApSipConnectionSensor"]
        self.assertEqual((api.is_on, sip.is_on), (True, False))

        listener.state = "registered"
        runtime.connected = False
        self.assertEqual((api.is_on, sip.is_on), (False, True))
        # The station's entities go unavailable with the API; these must not.
        self.assertFalse(sensors["SmartApRingingSensor"].available)
        for sensor in (api, sip):
            self.assertNotIn("available", dir(sensor))
        self.assertNotEqual(api._attr_unique_id, sip._attr_unique_id)

    async def test_without_a_sip_account_there_is_only_the_api_sensor(self) -> None:
        sensors = await self._sensors(
            entities.SmartApRuntime(client=None, stations=[], connected=True)
        )
        self.assertEqual(list(sensors), ["SmartApApiConnectionSensor"])

    async def test_a_sip_state_change_reaches_the_sensor(self) -> None:
        sip_listener = _load_submodule("sip_listener")
        hass = _Hass()
        hass.data[DOMAIN] = {_ENTRY_ID: {}}
        runtime = entities.SmartApRuntime(client=None, stations=[_station()])
        with (
            mock.patch.object(sip_listener, "SipListener") as listener,
            mock.patch.object(entities, "async_dispatcher_send") as send,
        ):
            entities._async_start_sip(hass, _entry(), runtime, "0010102", "pw")
            listener.call_args.kwargs["on_state_change"]("registered")
        sensor = (await self._sensors(runtime))["SmartApSipConnectionSensor"]
        send.assert_called_once_with(hass, sensor._signal)


if __name__ == "__main__":
    unittest.main()
