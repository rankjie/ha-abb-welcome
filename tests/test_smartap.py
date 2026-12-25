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

import pytest

from test_app_managed_pairing import _FakeHass, _load_config_flow, _run

_PKG_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "abb_welcome"

SMARTAP = "105807A7F030732"
STATION = "101807A7F04AAA0"


def _load_smartap():
    # A package of its own, so the module's relative imports resolve.
    package = types.ModuleType("abb_smartap_test")
    package.__path__ = [str(_PKG_DIR)]
    sys.modules["abb_smartap_test"] = package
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
    # Text that only looks like a number is no state, not an error.
    for text in ("--1", "\u00b2", "", "on"):
        assert smartap.lock_released(text) is None
    assert smartap.lock_released(" -1 ") is True


def test_options_decide_the_sip_account_even_when_they_clear_it() -> None:
    data = {"smartap_sip_username": "0010102", "smartap_sip_password": "setup"}
    assert smartap.sip_credentials(data, {}) == ("0010102", "setup")
    assert smartap.sip_credentials(
        data, {"smartap_sip_username": " 0010103 ", "smartap_sip_password": "new"}
    ) == ("0010103", "new")
    assert smartap.sip_credentials(
        data, {"smartap_sip_username": "", "smartap_sip_password": ""}
    ) is None
    assert smartap.sip_credentials({}, {}) is None


def test_the_sip_server_is_the_smart_ap_unless_another_one_is_set() -> None:
    data = {"gateway_ip": "192.0.2.20"}
    assert smartap.sip_server(data, {}) == ("192.0.2.20", 5060)
    pbx = {"smartap_sip_host": " 192.0.2.30 ", "smartap_sip_port": 5070}
    assert smartap.sip_server(data, pbx) == ("192.0.2.30", 5070)
    # Clearing the server in the options goes back to the Smart AP.
    assert smartap.sip_server(
        {**data, **pbx}, {"smartap_sip_host": "", "smartap_sip_port": 5060}
    ) == ("192.0.2.20", 5060)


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


class _OneShotMqtt(_FakeMqtt):
    """Plays the broker for ``fetch_configuration``."""

    def __init__(self, *, connack=0, connect_error=None, answer=True) -> None:
        super().__init__()
        self._connack = connack
        self._connect_error = connect_error
        self._answer = answer
        self.stopped = False

    def connect(self, host, port, keepalive=60) -> None:
        if self._connect_error is not None:
            raise self._connect_error

    def loop_start(self) -> None:
        code = types.SimpleNamespace(value=self._connack, is_failure=self._connack != 0)
        self.on_connect(self, None, None, code)

    def subscribe(self, topics, qos=0) -> None:
        super().subscribe(topics, qos)
        self.on_subscribe(self, None, 1, [])

    def publish(self, topic, payload, qos=0):
        info = super().publish(topic, payload, qos)
        if self._answer:
            self.on_message(self, None, types.SimpleNamespace(
                topic=topic.replace("query", "response"),
                payload=json.dumps(_config()).encode(),
            ))
        return info

    def disconnect(self) -> None:
        pass

    def loop_stop(self) -> None:
        self.stopped = True


def _fetch(monkeypatch, fake, host="192.0.2.20"):
    monkeypatch.setattr(smartap, "_new_mqtt_client", lambda _u, _p: fake)
    return smartap.fetch_configuration(host, 1883, "apiuser", "secret", timeout=0.01)


def test_fetch_configuration_asks_once_and_returns_the_model(monkeypatch) -> None:
    fake = _OneShotMqtt()
    assert _fetch(monkeypatch, fake) == _config()
    assert fake.subscribed == ["wipapi/apiuser/configuration/response"]
    assert fake.published == [("wipapi/apiuser/configuration/query", "", 1)]
    assert fake.stopped


def test_fetch_configuration_tells_a_wrong_login_from_other_failures(monkeypatch) -> None:
    with pytest.raises(smartap.SmartApAuthError):
        _fetch(monkeypatch, _OneShotMqtt(connack=5))
    for fake in (
        _OneShotMqtt(connack=3),
        _OneShotMqtt(answer=False),
        _OneShotMqtt(connect_error=OSError("unreachable")),
        # paho's own complaint about an empty host.
        _OneShotMqtt(connect_error=ValueError("Invalid host.")),
    ):
        with pytest.raises(smartap.SmartApError) as raised:
            _fetch(monkeypatch, fake)
        assert not isinstance(raised.value, smartap.SmartApAuthError)


def test_client_reports_a_refused_login_and_whether_it_was_the_password(monkeypatch) -> None:
    fake = _FakeMqtt()
    monkeypatch.setattr(smartap, "_new_mqtt_client", lambda _u, _p: fake)
    refused: list[bool] = []
    client = smartap.SmartApClient(
        "192.0.2.20", 1883, "apiuser", "wrong",
        on_config=lambda c: None, on_updates=lambda u: None,
        on_connection=lambda up: None, on_refused=refused.append,
    )
    for code in (5, 3):
        client._handle_connect(
            fake, None, None, types.SimpleNamespace(value=code, is_failure=True)
        )
    assert refused == [True, False]
    assert fake.subscribed == []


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
        module.CONF_SMARTAP_SIP_HOST: "",
        module.CONF_SMARTAP_SIP_PORT: 5060,
        "gateway_uuid": SMARTAP,
    }


def test_smartap_login_errors_keep_the_form_without_the_password(monkeypatch) -> None:
    module = _load_config_flow()
    for error, expected in (
        (module.SmartApAuthError("rejected"), "smartap_invalid_auth"),
        (module.SmartApError("timeout"), "smartap_cannot_connect"),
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


def test_a_blank_address_is_refused_before_connecting(monkeypatch) -> None:
    module = _load_config_flow()
    monkeypatch.setattr(
        module, "fetch_configuration", lambda *_args: pytest.fail("must not connect")
    )
    flow = module.ABBWelcomeConfigFlow()
    flow.hass = _FakeHass()
    result = _run(flow.async_step_smartap(
        {**_smartap_input(module), module.CONF_GATEWAY_IP: "   "}
    ))
    assert result["errors"] == {"base": "smartap_cannot_connect"}


def test_the_smartap_errors_and_options_have_their_own_texts() -> None:
    strings = json.loads(
        (_PKG_DIR / "strings.json").read_text(encoding="utf-8")
    )
    assert strings == json.loads(
        (_PKG_DIR / "translations" / "en.json").read_text(encoding="utf-8")
    )
    errors = strings["config"]["error"]
    assert "1883" in errors["smartap_cannot_connect"]
    assert "portal" not in errors["smartap_invalid_auth"].lower()
    assert "smartap" in strings["options"]["step"]
    assert "smartap_sip_username" not in strings["options"]["step"]["init"]["data"]
    assert "no video" not in strings["config"]["step"]["user"]["description"]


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
    assert result["step_id"] == "smartap"
    assert flow.suggested == {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_HOST: "",
        module.CONF_SMARTAP_SIP_PORT: 5060,
    }


def test_smartap_options_keep_the_password_when_left_empty(monkeypatch) -> None:
    module = _load_config_flow()
    flow = _options_flow(module, monkeypatch, {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
    })
    result = _run(flow.async_step_smartap({
        module.CONF_SMARTAP_SIP_USERNAME: " 0010102 ",
        module.CONF_SMARTAP_SIP_PASSWORD: "",
    }))
    assert result["data"] == {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
        module.CONF_SMARTAP_SIP_HOST: "",
        module.CONF_SMARTAP_SIP_PORT: 5060,
    }


def test_smartap_options_save_a_sip_server_and_ask_for_its_password(monkeypatch) -> None:
    module = _load_config_flow()
    flow = _options_flow(module, monkeypatch, {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
    })
    result = _run(flow.async_step_smartap({
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "",
        module.CONF_SMARTAP_SIP_HOST: " 192.0.2.30 ",
        module.CONF_SMARTAP_SIP_PORT: 5070,
    }))
    assert result["data"] == {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        # The Smart AP's password is not sent to another server.
        module.CONF_SMARTAP_SIP_PASSWORD: "",
        module.CONF_SMARTAP_SIP_HOST: "192.0.2.30",
        module.CONF_SMARTAP_SIP_PORT: 5070,
    }


def test_smartap_options_do_not_reuse_the_password_for_another_account(monkeypatch) -> None:
    module = _load_config_flow()
    flow = _options_flow(module, monkeypatch, {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
    })
    result = _run(flow.async_step_smartap({
        module.CONF_SMARTAP_SIP_USERNAME: "0010103",
        module.CONF_SMARTAP_SIP_PASSWORD: "",
    }))
    assert result["data"] == {
        module.CONF_SMARTAP_SIP_USERNAME: "0010103",
        module.CONF_SMARTAP_SIP_PASSWORD: "",
        module.CONF_SMARTAP_SIP_HOST: "",
        module.CONF_SMARTAP_SIP_PORT: 5060,
    }


def test_smartap_options_empty_account_turns_sip_off(monkeypatch) -> None:
    module = _load_config_flow()
    flow = _options_flow(module, monkeypatch, {}, {
        module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        module.CONF_SMARTAP_SIP_PASSWORD: "old",
    })
    result = _run(flow.async_step_smartap({module.CONF_SMARTAP_SIP_USERNAME: ""}))
    assert result["data"] == {
        module.CONF_SMARTAP_SIP_USERNAME: "",
        module.CONF_SMARTAP_SIP_PASSWORD: "",
        module.CONF_SMARTAP_SIP_HOST: "",
        module.CONF_SMARTAP_SIP_PORT: 5060,
    }


def test_a_sip_ring_belongs_to_the_only_outdoor_station() -> None:
    (station,) = smartap.outdoor_stations(_config())
    assert smartap.sip_ring_station([station]) is station
    assert smartap.sip_ring_station([station, station]) is None
    assert smartap.sip_ring_station([]) is None
    assert (smartap.SMARTAP_SIP_PORT, smartap.SMARTAP_SIP_TRANSPORT) == (5060, "tcp")


def test_smartap_secrets_are_redacted_in_logs_and_refresh_names_the_reload() -> None:
    redaction = importlib.import_module("abb_smartap_test.redaction")
    const = importlib.import_module("abb_smartap_test.const")
    logged = redaction.redact_log_value({
        "smartap_username": "apiuser",
        "smartap_password": "secret",
        "smartap_sip_username": "0010102",
        "smartap_sip_password": "sip-secret",
        "smartap_sip_host": "192.0.2.30",
    })
    assert set(logged.values()) == {redaction.REDACTED}

    message = const.topology_refresh_error(
        {const.CONF_GATEWAY_PROFILE: const.GATEWAY_PROFILE_SMARTAP_LOCAL}
    )
    assert "reload" in message and "re-pair" not in message
    assert "re-pair" in const.topology_refresh_error(
        {const.CONF_GATEWAY_PROFILE: const.GATEWAY_PROFILE_APP_MANAGED}
    )


# ---- new password, new address ----------------------------------------------


class _Entries:
    """The part of ``hass.config_entries`` the flows use."""

    def __init__(self, entry) -> None:
        self.entry = entry
        self.reloaded: list[str] = []

    def async_get_entry(self, entry_id):
        return self.entry

    def async_update_entry(self, entry, *, data, title) -> None:
        entry.data, entry.title = data, title

    async def async_reload(self, entry_id) -> None:
        self.reloaded.append(entry_id)


def _existing_flow(module, monkeypatch, *, serial=SMARTAP, profile=None, fetch=None):
    entry = types.SimpleNamespace(
        entry_id="entry-1",
        unique_id=serial,
        title="Smart Access Point (192.0.2.20)",
        data={
            module.CONF_GATEWAY_PROFILE: profile or module.GATEWAY_PROFILE_SMARTAP_LOCAL,
            module.CONF_GATEWAY_IP: "192.0.2.20",
            module.CONF_SMARTAP_PORT: 1883,
            module.CONF_SMARTAP_USERNAME: "apiuser",
            module.CONF_SMARTAP_PASSWORD: "old",
            module.CONF_SMARTAP_SIP_USERNAME: "0010102",
        },
    )
    calls: list[tuple] = []

    def default_fetch(*args):
        calls.append(args)
        return _config()

    monkeypatch.setattr(module, "fetch_configuration", fetch or default_fetch)
    flow = module.ABBWelcomeConfigFlow()
    flow.hass = _FakeHass()
    flow.hass.config_entries = _Entries(entry)
    flow.context = {"entry_id": entry.entry_id}
    return flow, entry, calls


def test_reauth_checks_the_new_password_then_saves_and_reloads(monkeypatch) -> None:
    module = _load_config_flow()
    flow, entry, calls = _existing_flow(module, monkeypatch)

    form = _run(flow.async_step_reauth(entry.data))
    assert (form["type"], form["step_id"]) == ("form", "reauth_confirm")
    assert form["description_placeholders"] == {"username": "apiuser"}

    result = _run(flow.async_step_reauth_confirm({module.CONF_SMARTAP_PASSWORD: "new"}))

    assert calls == [("192.0.2.20", 1883, "apiuser", "new")]
    assert result == {"type": "abort", "reason": "reauth_successful"}
    assert entry.data[module.CONF_SMARTAP_PASSWORD] == "new"
    assert entry.data[module.CONF_SMARTAP_SIP_USERNAME] == "0010102"
    assert flow.hass.config_entries.reloaded == ["entry-1"]


def test_reauth_keeps_the_old_password_when_the_new_one_is_rejected(monkeypatch) -> None:
    module = _load_config_flow()

    def fetch(*_args):
        raise module.SmartApAuthError("rejected")

    flow, entry, _calls = _existing_flow(module, monkeypatch, fetch=fetch)
    result = _run(flow.async_step_reauth_confirm({module.CONF_SMARTAP_PASSWORD: "bad"}))

    assert result["errors"] == {"base": "smartap_invalid_auth"}
    assert entry.data[module.CONF_SMARTAP_PASSWORD] == "old"
    assert flow.hass.config_entries.reloaded == []


def test_reconfigure_moves_the_entry_to_a_new_address_and_user(monkeypatch) -> None:
    module = _load_config_flow()
    flow, entry, calls = _existing_flow(module, monkeypatch)

    form = _run(flow.async_step_reconfigure())
    assert form["step_id"] == "reconfigure"
    assert flow.suggested_values == {
        module.CONF_GATEWAY_IP: "192.0.2.20",
        module.CONF_SMARTAP_PORT: 1883,
        module.CONF_SMARTAP_USERNAME: "apiuser",
    }

    result = _run(flow.async_step_reconfigure({
        module.CONF_GATEWAY_IP: " 192.0.2.99 ",
        module.CONF_SMARTAP_PORT: 1884,
        module.CONF_SMARTAP_USERNAME: "Other",
        module.CONF_SMARTAP_PASSWORD: "",
    }))

    # An empty password field keeps the stored one.
    assert calls == [("192.0.2.99", 1884, "other", "old")]
    assert result == {"type": "abort", "reason": "reconfigure_successful"}
    assert entry.title == "Smart Access Point (192.0.2.99)"
    assert entry.data[module.CONF_GATEWAY_IP] == "192.0.2.99"
    assert entry.data[module.CONF_SMARTAP_USERNAME] == "other"
    assert entry.data[module.CONF_SMARTAP_SIP_USERNAME] == "0010102"
    assert flow.hass.config_entries.reloaded == ["entry-1"]


def test_a_title_the_user_chose_survives_reauth_and_reconfigure(monkeypatch) -> None:
    module = _load_config_flow()
    flow, entry, _calls = _existing_flow(module, monkeypatch)
    entry.title = "Front door"

    _run(flow.async_step_reauth_confirm({module.CONF_SMARTAP_PASSWORD: "new"}))
    assert entry.title == "Front door"

    _run(flow.async_step_reconfigure({
        module.CONF_GATEWAY_IP: "192.0.2.99",
        module.CONF_SMARTAP_PORT: 1883,
        module.CONF_SMARTAP_USERNAME: "apiuser",
        module.CONF_SMARTAP_PASSWORD: "",
    }))
    assert entry.title == "Front door"


def test_reconfigure_refuses_another_smart_access_point(monkeypatch) -> None:
    module = _load_config_flow()
    flow, entry, _calls = _existing_flow(module, monkeypatch, serial="OTHER-SERIAL")
    result = _run(flow.async_step_reconfigure({
        module.CONF_GATEWAY_IP: "192.0.2.99",
        module.CONF_SMARTAP_PORT: 1883,
        module.CONF_SMARTAP_USERNAME: "apiuser",
        module.CONF_SMARTAP_PASSWORD: "new",
    }))
    assert result["errors"] == {"base": "smartap_wrong_device"}
    assert entry.data[module.CONF_GATEWAY_IP] == "192.0.2.20"
    assert flow.hass.config_entries.reloaded == []


def test_reconfigure_is_for_smart_access_point_entries_only(monkeypatch) -> None:
    module = _load_config_flow()
    flow, _entry, _calls = _existing_flow(
        module, monkeypatch, profile=module.GATEWAY_PROFILE_WEB_ADMIN
    )
    assert _run(flow.async_step_reconfigure()) == {
        "type": "abort", "reason": "reconfigure_unsupported",
    }


def test_every_new_flow_text_exists() -> None:
    strings = json.loads((_PKG_DIR / "strings.json").read_text(encoding="utf-8"))
    config = strings["config"]
    assert {"reauth_confirm", "reconfigure"} <= set(config["step"])
    assert "{username}" in config["step"]["reauth_confirm"]["description"]
    assert "smartap_wrong_device" in config["error"]
    assert {
        "reauth_successful", "reconfigure_successful", "reconfigure_unsupported",
    } <= set(config["abort"])
    issue = strings["issues"]["smartap_sip_auth"]
    assert "{entry}" in issue["description"] and "{account}" in issue["description"]
