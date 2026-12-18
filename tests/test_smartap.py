"""Tests for the Smart Access Point local API profile.

The payloads follow what a Smart Access Point Pro V6.68 sent; serial numbers
are the samples from ABB's developer portal.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path

from test_app_managed_pairing import _FakeHass, _load_config_flow, _run

_PKG_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "abb_welcome"

SMARTAP = "105807A7F030732"
STATION = "101807A7F04AAA0"


def _load_smartap():
    spec = importlib.util.spec_from_file_location(
        "abb_smartap_test.smartap", _PKG_DIR / "smartap.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["abb_smartap_test.smartap"] = module
    spec.loader.exec_module(module)
    return module


smartap = _load_smartap()


def _config(*, lock_value=0) -> dict:
    return {
        "data": {
            "project": {"wipapSerialNumber": SMARTAP, "accesstoken": "accesstoken"},
            "desap": {"version": "V6.68", "activateLocalAPI": 1},
            "devices": [
                {
                    "deviceTypeId": 1,
                    "serialNumber": SMARTAP,
                    "displayName": "Smart Access Point",
                    "channels": [{"i": 1, "nameId": "0610", "outputs": [{"i": 0, "value": 0}]}],
                }
            ],
            "devicelist": [
                {
                    "serialNumber": STATION,
                    "shortSerialNumber": "XYZ",
                    "channels": [
                        {"i": 0, "functionId": 244, "inputs": [{"i": 0, "value": 0}],
                         "outputs": [{"i": 0, "pairingId": "1001", "value": 8}]},
                        {"i": 1, "functionId": 245, "inputs": [{"i": 0, "value": 0}],
                         "outputs": [{"i": 0, "pairingId": "1001", "value": lock_value}]},
                        {"i": 2, "functionId": "101", "inputs": [],
                         "outputs": [{"i": 0, "pairingId": "1001",
                                      "value": {"status": 0, "block": 1, "floor": 1, "room": 1}}]},
                    ],
                },
                # Assigned, but neither a door opener nor a call channel.
                {"serialNumber": "999", "channels": [{"i": 0, "functionId": 1}]},
            ],
        }
    }


def test_paths_and_set_payload_match_the_api() -> None:
    assert smartap.topic_base("apiuser") == "wipapi/apiuser/"
    assert smartap.datapoint_path(STATION, 1, 0, output=False) == f"{STATION}/ch0001/idp0000"
    assert smartap.datapoint_path(STATION, 2, 0, output=True) == f"{STATION}/ch0002/odp0000"
    assert json.loads(smartap.set_datapoint_payload(f"{STATION}/ch0001/idp0000", 1)) == {
        "attributes": {"value": 1},
        "path": f"{STATION}/ch0001/idp0000",
    }
    assert json.loads(
        smartap.set_datapoint_payload("p", 1, second_lock=True)
    )["attributes"] == {"value": 1, "is_secondlock": 1}


def test_outdoor_stations_come_from_the_devicelist_by_channel_function() -> None:
    config = _config(lock_value=1)
    assert smartap.smartap_serial(config) == SMARTAP
    assert smartap.smartap_firmware(config) == "V6.68"
    (station,) = smartap.outdoor_stations(config)
    assert station.serial == STATION
    assert station.name == "Outdoor station XYZ"
    assert station.open_path == f"{STATION}/ch0001/idp0000"
    assert station.lock_state_path == f"{STATION}/ch0001/odp0000"
    assert station.call_path == f"{STATION}/ch0002/odp0000"
    assert station.lock_state is True


def test_a_user_without_assigned_stations_gets_none() -> None:
    config = _config()
    config["data"]["devicelist"] = []
    assert smartap.outdoor_stations(config) == []


def test_notifications_give_path_value_pairs_and_skip_counters() -> None:
    ring = {
        "devices": [
            {"path": f"{STATION}/ch0002/odp0000",
             "attributes": {"value": {"status": 0, "block": 1, "floor": 1, "room": 1}}}
        ],
        "datatype": "part",
        "pushID": 63,
    }
    ((path, value),) = smartap.notification_updates(ring)
    assert path == f"{STATION}/ch0002/odp0000"
    assert smartap.call_details(value) == {"status": 0, "block": 1, "floor": 1, "room": 1}
    assert smartap.notification_updates({"messagecounts": [], "pushID": 64}) == []
    assert smartap.call_details(0) is None
    assert smartap.lock_released(1) is True
    assert smartap.lock_released(0) is False
    assert smartap.lock_released({"x": 1}) is None


class _FakeMqtt:
    def __init__(self) -> None:
        self.published: list[tuple[str, str, int]] = []
        self.subscribed: list = []

    def reconnect_delay_set(self, **_kwargs) -> None:
        pass

    def subscribe(self, topics, qos=0) -> None:
        self.subscribed.append(topics)

    def publish(self, topic, payload, qos=0):
        self.published.append((topic, payload, qos))
        return types.SimpleNamespace(rc=0)


def _client(monkeypatch, received: dict):
    fake = _FakeMqtt()
    monkeypatch.setattr(smartap, "_new_mqtt_client", lambda _u, _p: fake)
    client = smartap.SmartApClient(
        "192.0.2.20", 1883, "apiuser", "secret",
        on_config=lambda c: received.setdefault("config", []).append(c),
        on_updates=lambda u: received.setdefault("updates", []).append(u),
        on_connection=lambda up: received.setdefault("connection", []).append(up),
    )
    return client, fake


def test_client_subscribes_then_sends_heartbeat_and_query(monkeypatch) -> None:
    received: dict = {}
    client, fake = _client(monkeypatch, received)
    assert client.set_datapoint("p", 1) is False  # not connected yet

    client._handle_connect(fake, None, None, types.SimpleNamespace(is_failure=False))
    assert fake.subscribed == [[
        ("wipapi/apiuser/configuration/response", 1),
        ("wipapi/apiuser/notification", 1),
    ]]
    client._handle_subscribe(fake, None, 1, [])
    assert received["connection"] == [True]
    assert [topic for topic, _p, _q in fake.published] == [
        "wipapi/apiuser/heartbeat",
        "wipapi/apiuser/configuration/query",
    ]

    assert client.set_datapoint(f"{STATION}/ch0001/idp0000", 1) is True
    topic, payload, _qos = fake.published[-1]
    assert topic == "wipapi/apiuser/datapoint/set"
    assert json.loads(payload)["path"] == f"{STATION}/ch0001/idp0000"

    client._handle_disconnect(fake, None, None, "lost")
    assert received["connection"] == [True, False]
    assert client.set_datapoint("p", 1) is False


def test_client_routes_responses_and_notifications(monkeypatch) -> None:
    received: dict = {}
    client, fake = _client(monkeypatch, received)

    def message(topic, body):
        return types.SimpleNamespace(topic=topic, payload=json.dumps(body).encode())

    client._handle_message(fake, None, message("wipapi/apiuser/configuration/response", _config()))
    client._handle_message(fake, None, message(
        "wipapi/apiuser/notification",
        {"devices": [{"path": f"{STATION}/ch0001/odp0000", "attributes": {"value": 1}}]},
    ))
    client._handle_message(fake, None, message("wipapi/apiuser/notification", {"messagecounts": []}))
    client._handle_message(fake, None, types.SimpleNamespace(
        topic="wipapi/apiuser/notification", payload=b"not json"))

    assert smartap.smartap_serial(received["config"][0]) == SMARTAP
    assert received["updates"] == [[(f"{STATION}/ch0001/odp0000", 1)]]


# ---- config flow -------------------------------------------------------------


def _smartap_input(module, username="ApiUser") -> dict:
    return {
        module.CONF_GATEWAY_IP: " 192.0.2.20 ",
        module.CONF_SMARTAP_PORT: 1883,
        module.CONF_SMARTAP_USERNAME: username,
        module.CONF_SMARTAP_PASSWORD: "secret",
    }


def test_choosing_the_smartap_profile_shows_its_own_form() -> None:
    module = _load_config_flow()
    assert smartap.SMARTAP_PROFILE == module.GATEWAY_PROFILE_SMARTAP_LOCAL
    assert smartap.is_smartap_entry(
        {module.CONF_GATEWAY_PROFILE: module.GATEWAY_PROFILE_SMARTAP_LOCAL}
    )
    flow = module.ABBWelcomeConfigFlow()
    flow.hass = _FakeHass()
    result = _run(flow.async_step_user(
        {module.CONF_GATEWAY_PROFILE: module.GATEWAY_PROFILE_SMARTAP_LOCAL}
    ))
    assert result["type"] == "form"
    assert result["step_id"] == "smartap"
    assert module.GATEWAY_PROFILE_SMARTAP_LOCAL in module.GATEWAY_PROFILES


def test_smartap_entry_stores_lowercase_user_and_serial(monkeypatch) -> None:
    module = _load_config_flow()
    calls = []

    def fetch(host, port, username, password):
        calls.append((host, port, username, password))
        return _config()

    monkeypatch.setattr(module, "fetch_configuration", fetch)
    flow = module.ABBWelcomeConfigFlow()
    flow.hass = _FakeHass()
    result = _run(flow.async_step_smartap(_smartap_input(module)))

    assert calls == [("192.0.2.20", 1883, "apiuser", "secret")]
    assert result["type"] == "create_entry"
    assert flow.unique_id == SMARTAP
    assert result["data"] == {
        module.CONF_GATEWAY_PROFILE: module.GATEWAY_PROFILE_SMARTAP_LOCAL,
        module.CONF_GATEWAY_IP: "192.0.2.20",
        module.CONF_SMARTAP_PORT: 1883,
        module.CONF_SMARTAP_USERNAME: "apiuser",
        module.CONF_SMARTAP_PASSWORD: "secret",
        module.CONF_SMARTAP_SIP_USERNAME: "",
        module.CONF_SMARTAP_SIP_PASSWORD: "",
        "gateway_uuid": SMARTAP,
    }


def test_smartap_login_errors_keep_the_form_without_the_password(monkeypatch) -> None:
    module = _load_config_flow()
    for error, expected in (
        (module.SmartApAuthError("rejected"), "invalid_auth"),
        (module.SmartApError("timeout"), "cannot_connect"),
    ):
        def fetch(*_args, _error=error):
            raise _error

        monkeypatch.setattr(module, "fetch_configuration", fetch)
        flow = module.ABBWelcomeConfigFlow()
        flow.hass = _FakeHass()
        result = _run(flow.async_step_smartap(_smartap_input(module)))
        assert result["type"] == "form"
        assert result["errors"] == {"base": expected}
        assert module.CONF_SMARTAP_PASSWORD not in flow.suggested_values


def _options_flow(module, monkeypatch, data, options=None):
    # The shared OptionsFlow stub lacks what Home Assistant's has.
    stub = sys.modules["homeassistant.config_entries"].OptionsFlow
    monkeypatch.setattr(
        stub, "add_suggested_values_to_schema",
        lambda self, schema, values: (self.__dict__.update(suggested=dict(values)), schema)[1],
        raising=False,
    )
    entry = types.SimpleNamespace(
        data={module.CONF_GATEWAY_PROFILE: module.GATEWAY_PROFILE_SMARTAP_LOCAL, **data},
        options=options or {},
    )
    return module.ABBWelcomeOptionsFlow(entry)


def test_smartap_options_show_the_sip_account_without_its_password(monkeypatch) -> None:
    module = _load_config_flow()
    flow = _options_flow(module, monkeypatch, {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
    })
    result = _run(flow.async_step_init())
    assert result["type"] == "form"
    assert flow.suggested == {module.CONF_SMARTAP_SIP_USERNAME: "0010102"}


def test_smartap_options_keep_the_password_when_left_empty(monkeypatch) -> None:
    module = _load_config_flow()
    flow = _options_flow(module, monkeypatch, {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
    })
    result = _run(flow.async_step_init({
        module.CONF_SMARTAP_SIP_USERNAME: " 0010102 ",
        module.CONF_SMARTAP_SIP_PASSWORD: "",
    }))
    assert result["data"] == {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
    }


def test_smartap_options_empty_account_turns_sip_off(monkeypatch) -> None:
    module = _load_config_flow()
    flow = _options_flow(module, monkeypatch, {}, {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
    })
    result = _run(flow.async_step_init({module.CONF_SMARTAP_SIP_USERNAME: ""}))
    assert result["data"] == {
        module.CONF_SMARTAP_SIP_USERNAME: "",
        module.CONF_SMARTAP_SIP_PASSWORD: "",
    }


def test_a_sip_ring_belongs_to_the_only_outdoor_station() -> None:
    (station,) = smartap.outdoor_stations(_config())
    assert smartap.sip_ring_station([station]) is station
    assert smartap.sip_ring_station([station, station]) is None
    assert smartap.sip_ring_station([]) is None
    assert (smartap.SMARTAP_SIP_PORT, smartap.SMARTAP_SIP_TRANSPORT) == (5060, "tcp")
