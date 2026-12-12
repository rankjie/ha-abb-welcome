"""Doors learned from rings on app-managed devices whose ACL lists none."""

from __future__ import annotations

import ast
import asyncio
import base64
import importlib.util
import logging
import sys
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_PKG_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "abb_welcome"
_PACKAGE = "abb_learned_doors_test"
package = types.ModuleType(_PACKAGE)
package.__path__ = [str(_PKG_DIR)]
sys.modules[_PACKAGE] = package


def _load(name):
    full_name = f"{_PACKAGE}.{name}"
    spec = importlib.util.spec_from_file_location(full_name, _PKG_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[full_name] = module
    spec.loader.exec_module(module)
    return module


const = _load("const")
_load("redaction")
_load("text")
portal = _load("portal")

DOMAIN = "sip.example.invalid"
APP = {const.CONF_GATEWAY_PROFILE: const.GATEWAY_PROFILE_APP_MANAGED}


def _entry_data(doors=None, **extra):
    return {**APP, "sip_domain": DOMAIN, "doors": doors or [], **extra}


# --- ACL parsing -----------------------------------------------------------


@pytest.fixture(scope="module")
def rsa_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    secret = key.public_key().encrypt(b"synthetic-password", padding.PKCS1v15())
    return base64.b64encode(secret).decode(), pem


def test_acl_without_outdoor_stations_is_accepted(rsa_key):
    secret, pem = rsa_key
    payload = f"{secret}\n[network]\ndomain={DOMAIN}\nlocalid=synthetic-local\n\x00\x00"

    password, domain, doors = portal.parse_acl_update(payload, pem)

    assert (password, domain, doors) == ("synthetic-password", DOMAIN, [])
    assert portal.acl_local_id(payload) == "synthetic-local"


def test_acl_without_a_domain_is_still_rejected(rsa_key):
    secret, pem = rsa_key
    with pytest.raises(portal.PortalError, match="network domain"):
        portal.parse_acl_update(f"{secret}\n[network]\nlocalid=x\n", pem)


@pytest.mark.parametrize("record", [
    "name=Front",
    "address=",
    "address=not-a-station",
    "address=sip:@sip.example.invalid",
    "address=sip:100000001@",
    "address=sip:100000001@sip.example.invalid\n"
    "[outdoorstation_2]\naddress=sip:100000001@sip.example.invalid;transport=tls",
])
def test_invalid_listed_stations_do_not_activate_learning_or_create_ambiguous_doors(
    rsa_key, record
):
    encrypted, pem = rsa_key
    payload = f"{encrypted}\n[network]\ndomain={DOMAIN}\n[outdoorstation_1]\n{record}\n"
    with pytest.raises(portal.PortalError, match="station"):
        portal.parse_acl_update(payload, pem)


def test_acl_keeps_station_uri_parameters_and_the_paired_permission(rsa_key):
    encrypted, pem = rsa_key
    address = f"sip:front@{DOMAIN}:5061;transport=tls;user=phone"
    payload = (
        f"{encrypted}\n[network]\ndomain={DOMAIN}\nsystemtype=GlobalIP\n"
        "[user_0]\nusername=ha-client\nopendoor=no\n"
        f"[outdoorstation_1]\nname=Front\naddress={address}\n"
    )
    _, _, doors = portal.parse_acl_update(payload, pem, "ha-client")
    assert doors == [
        {"name": "Front", "address": address, "station_id": "front", "can_unlock": False}
    ]


# --- which entries learn ---------------------------------------------------


@pytest.mark.parametrize(
    ("data", "learns"),
    [
        (_entry_data(), True),
        (_entry_data([{"station_id": "1", const.DOOR_LEARNED_FROM_RING: True}]), True),
        # ACL-listed doors keep the entry's topology fixed.
        (_entry_data([{"station_id": "1"}]), False),
        (
            _entry_data(
                [
                    {"station_id": "1", const.DOOR_LEARNED_FROM_RING: True},
                    {"station_id": "2"},
                ]
            ),
            False,
        ),
        # Web-admin and legacy entries take doors from the gateway admin.
        (
            {
                const.CONF_GATEWAY_PROFILE: const.GATEWAY_PROFILE_WEB_ADMIN,
                "sip_domain": DOMAIN,
                "doors": [],
            },
            False,
        ),
        ({"sip_domain": DOMAIN, "doors": []}, False),
        ({**_entry_data(), const.CONF_GATEWAY_PROFILE: "unknown"}, False),
    ],
)
def test_only_app_managed_entries_without_acl_doors_learn(data, learns):
    assert const.learns_doors_from_ring(data) is learns


def test_rings_from_two_stations_add_two_doors():
    data = _entry_data()

    first = const.doors_with_ring_station(data, "100000001")
    assert first == [
        {
            "name": "Door (100000001)",
            "address": f"sip:100000001@{DOMAIN}",
            "station_id": "100000001",
            "body": "1",
            "index": 0,
            const.DOOR_LEARNED_FROM_RING: True,
        }
    ]
    data["doors"] = first
    assert const.doors_with_ring_station(data, "100000001") is None

    second = const.doors_with_ring_station(data, "100000002")
    assert [door["station_id"] for door in second] == ["100000001", "100000002"]
    assert second[0] == first[0]
    assert second[1]["index"] == 1
    # The stored list is not changed in place.
    assert len(data["doors"]) == 1


def test_learned_doors_carry_the_pairing_localid():
    data = _entry_data(**{const.CONF_ACL_LOCAL_ID: "synthetic-local"})
    (door,) = const.doors_with_ring_station(data, "100000001")
    assert door["local_id"] == "synthetic-local"


@pytest.mark.parametrize(
    ("data", "station_id"),
    [
        (_entry_data([{"station_id": "100000001"}]), "100000002"),
        (_entry_data(), ""),
        (_entry_data(), "   "),
        ({**APP, "doors": []}, "100000001"),
    ],
)
def test_nothing_is_learned_without_a_learning_entry_or_station(data, station_id):
    assert const.doors_with_ring_station(data, station_id) is None


def test_learned_doors_are_unlockable_and_usable_for_hybrid_routing():
    doors = const.doors_with_ring_station(_entry_data(), "100000001")
    assert const.unlockable_station_ids(doors) == ("100000001",)
    data = _entry_data(doors)
    options = {
        const.CONF_UNLOCK_STRATEGY: const.UNLOCK_STRATEGY_HYBRID,
        const.CONF_DEFAULT_UNLOCK_STATION_ID: "100000001",
    }
    assert const.normalized_unlock_routing(data, options) == (
        const.UNLOCK_STRATEGY_HYBRID,
        "100000001",
    )


# --- buttons ---------------------------------------------------------------


class _Registry:
    def __init__(self, entities=None):
        self.entities = dict(entities or {})
        self.removed = []

    def async_get_entity_id(self, domain, platform, unique_id):
        return self.entities.get((domain, platform, unique_id))

    def async_remove(self, entity_id):
        self.removed.append(entity_id)


@pytest.fixture
def button_module(monkeypatch):
    registry = _Registry()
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
        "homeassistant.helpers.entity_registry": {"async_get": lambda hass: registry},
        f"{_PACKAGE}.coordinator": {"ABBWelcomeCoordinator": object},
        f"{_PACKAGE}.device": {"gateway_device_info": lambda data: {}},
    }
    for name, attrs in stubs.items():
        module = types.ModuleType(name)
        module.__dict__.update(attrs)
        monkeypatch.setitem(sys.modules, name, module)
    module = _load("button")
    module.test_registry = registry
    return module


def _setup_buttons(module, data):
    entry = types.SimpleNamespace(entry_id="entry", data={"gateway_uuid": "gw", **data})
    hass = types.SimpleNamespace(
        data={module.DOMAIN: {"entry": {"sip_client": object(), "coordinator": None}}}
    )
    entities = []
    asyncio.run(module.async_setup_entry(hass, entry, entities.extend))
    return entities


def test_door_less_entry_gets_a_placeholder_that_asks_for_a_ring(button_module):
    (button,) = _setup_buttons(button_module, _entry_data())

    assert isinstance(button, button_module.ABBWelcomePendingDoorButton)
    assert button._attr_name == "Open door"
    assert button._attr_unique_id == "gw_door_pending_ring"
    with pytest.raises(Exception, match="ring the doorbell once") as err:
        asyncio.run(button.async_press())
    assert type(err.value).__name__ == "HomeAssistantError"


def test_learned_doors_replace_the_placeholder(button_module):
    registry = button_module.test_registry
    registry.entities[("button", "abb_welcome", "gw_door_pending_ring")] = (
        "button.open_door"
    )
    data = _entry_data()
    data["doors"] = const.doors_with_ring_station(data, "100000001")
    data["doors"] = const.doors_with_ring_station(data, "100000002")

    buttons = _setup_buttons(button_module, data)

    assert [type(b).__name__ for b in buttons] == ["ABBWelcomeRingOnlyDoorButton"] * 2
    assert [b._attr_name for b in buttons] == ["Door (100000001)", "Door (100000002)"]
    assert [b._attr_unique_id for b in buttons] == ["gw_100000001", "gw_100000002"]
    assert registry.removed == ["button.open_door"]


# --- Ring-only doors: controls follow the door's own call -------------------


def test_only_learned_doors_require_a_ring():
    (learned,) = const.doors_with_ring_station(_entry_data(), "100000001")
    assert const.door_requires_ring(learned)
    assert not const.door_requires_ring({"name": "Front", "station_id": "100000001"})
    assert not const.door_requires_ring(None)


class _Listener:
    def __init__(self, stations=()):
        self.stations = set(stations)

    def has_call_with_station(self, station_id):
        return station_id in self.stations


class _Dialer:
    def __init__(self, station=None):
        self.station = station

    def in_call_with(self, station_id):
        return station_id == self.station


class _SipClient:
    def __init__(self, without_call=False):
        self.unlocks = []
        self.without_call = without_call

    def door_station_id(self, door):
        return door["station_id"]

    def opens_without_call(self, door):
        return self.without_call

    def dtmf_unlock(self, door, body):
        return None

    def invite_route_message(self, door, body):
        return None

    def unlock_door(self, door, body=None, *, force_fast=False):
        self.unlocks.append((door["station_id"], body, force_fast))
        return True


class _ButtonHass:
    def __init__(self, module, listener=None, dialer=None):
        self.data = {
            module.DOMAIN: {
                "entry": {"sip_listener": listener, "intercom_dialer": dialer}
            }
        }

    async def async_add_executor_job(self, func, *args):
        return func(*args)


def _ring_only_button(module, listener=None, dialer=None, without_call=False):
    (door,) = const.doors_with_ring_station(_entry_data(), "100000001")
    sip_client = _SipClient(without_call)
    button = module.ABBWelcomeRingOnlyDoorButton(sip_client, door, "gw", "entry", {})
    button.hass = _ButtonHass(module, listener, dialer)
    return button, sip_client


def test_ring_only_door_is_unavailable_and_refuses_without_a_call(button_module):
    button, sip_client = _ring_only_button(
        button_module, _Listener({"100000002"}), _Dialer()
    )

    assert button.available is False
    with pytest.raises(Exception, match="opens only while it rings") as err:
        asyncio.run(button.async_press())
    assert type(err.value).__name__ == "HomeAssistantError"
    assert sip_client.unlocks == []


@pytest.mark.parametrize(
    ("listener", "dialer"),
    [(_Listener({"100000001"}), _Dialer()), (_Listener(), _Dialer("100000001"))],
)
def test_ring_only_door_opens_with_the_fast_route_during_its_call(
    button_module, listener, dialer
):
    button, sip_client = _ring_only_button(button_module, listener, dialer)

    assert button.available is True
    asyncio.run(button.async_press())
    assert sip_client.unlocks == [("100000001", None, True)]


def test_ring_only_door_opened_by_a_plain_message_stays_available(button_module):
    button, sip_client = _ring_only_button(
        button_module, _Listener(), _Dialer(), without_call=True
    )

    assert button.available is True
    asyncio.run(button.async_press())
    assert sip_client.unlocks == [("100000001", None, False)]


def test_door_call_poll_stops_and_refreshes_once_the_call_ends(button_module):
    listener = _Listener({"100000001"})
    button, _ = _ring_only_button(button_module, listener)
    writes = []
    button.async_write_ha_state = lambda: writes.append(button.available)
    stopped = []
    button._door_call_unsub_poll = lambda: stopped.append(True)

    button._door_call_tick()
    assert writes == []
    assert stopped == []

    listener.stations.clear()
    button._door_call_tick()

    assert writes == [False]
    assert stopped == [True]
    assert button._door_call_unsub_poll is None


def test_door_call_start_ignores_rings_for_other_stations(button_module):
    button, _ = _ring_only_button(button_module, _Listener({"100000002"}))
    writes = []
    button.async_write_ha_state = lambda: writes.append(button.available)

    button._on_door_call_started()

    assert writes == []
    assert button._door_call_unsub_poll is None


@pytest.mark.parametrize(
    "data",
    [
        _entry_data([{"name": "Front", "station_id": "100000001"}]),
        {const.CONF_GATEWAY_PROFILE: const.GATEWAY_PROFILE_WEB_ADMIN, "doors": []},
    ],
)
def test_entries_that_do_not_learn_get_no_placeholder(button_module, data):
    buttons = _setup_buttons(button_module, data)
    assert not any(
        isinstance(b, button_module.ABBWelcomePendingDoorButton) for b in buttons
    )
    assert button_module.test_registry.removed == []


# --- storing a learned door and reloading ----------------------------------


def _learn_helper():
    source = _PKG_DIR / "__init__.py"
    wanted_functions = {"_learn_door_from_ring"}
    wanted_constants = {"_LEARNED_DOOR_RELOAD_DELAY", "_LEARNED_DOOR_RELOAD_MAX_WAIT"}
    nodes = [
        node
        for node in ast.parse(source.read_text(encoding="utf-8")).body
        if (isinstance(node, ast.FunctionDef) and node.name in wanted_functions)
        or (
            isinstance(node, ast.Assign)
            and any(
                isinstance(t, ast.Name) and t.id in wanted_constants
                for t in node.targets
            )
        )
    ]
    fired = []
    namespace = {
        "asyncio": asyncio,
        "_LOGGER": logging.getLogger(__name__),
        "_fire_discovery_changed": lambda hass, entry, **kw: fired.append(kw),
        "HomeAssistant": object,
        "ConfigEntry": object,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), "exec"), namespace)
    assert namespace["_LEARNED_DOOR_RELOAD_DELAY"] >= 5
    namespace["_LEARNED_DOOR_RELOAD_DELAY"] = 0.01
    namespace["_LEARNED_DOOR_RELOAD_MAX_WAIT"] = 1
    return namespace, fired


class _FakeHass:
    def __init__(self):
        self.reloads = []
        self.tasks = []
        self.config_entries = types.SimpleNamespace(
            async_update_entry=self._update, async_reload=self._reload
        )

    @staticmethod
    def _update(entry, *, data):
        entry.data = data

    async def _reload(self, entry_id):
        self.reloads.append((entry_id, asyncio.get_running_loop().time()))

    def async_create_task(self, coro):
        task = asyncio.get_running_loop().create_task(coro)
        self.tasks.append(task)
        return task


def _entry(data):
    tasks = []
    entry = types.SimpleNamespace(entry_id="entry", data=data, tasks=tasks)
    entry.async_create_background_task = (
        lambda hass, coro, name: tasks.append(asyncio.get_running_loop().create_task(coro))
    )
    return entry


async def _drain(hass, entry):
    while entry.tasks or hass.tasks:
        pending = [*entry.tasks, *hass.tasks]
        entry.tasks.clear()
        hass.tasks.clear()
        await asyncio.gather(*pending)


def test_two_stations_learned_before_the_reload_share_one_reload():
    namespace, fired = _learn_helper()
    learn = namespace["_learn_door_from_ring"]

    async def scenario():
        hass = _FakeHass()
        entry = _entry(_entry_data())
        entry_data = {}
        learn(hass, entry, entry_data, const.doors_with_ring_station(entry.data, "1001"))
        learn(hass, entry, entry_data, const.doors_with_ring_station(entry.data, "1002"))
        await _drain(hass, entry)
        return hass, entry

    hass, entry = asyncio.run(scenario())

    assert [door["station_id"] for door in entry.data["doors"]] == ["1001", "1002"]
    assert entry.data[const.CONF_GATEWAY_PROFILE] == const.GATEWAY_PROFILE_APP_MANAGED
    assert len(hass.reloads) == 1
    assert [event["station_id"] for event in fired] == ["1001", "1002"]
    assert {event["reason"] for event in fired} == {"door_learned"}


def test_reload_waits_until_the_ring_that_taught_the_door_ends():
    namespace, _ = _learn_helper()
    learn = namespace["_learn_door_from_ring"]

    async def scenario():
        hass = _FakeHass()
        entry = _entry(_entry_data())
        listener = types.SimpleNamespace(has_calls_in_progress=True)
        entry_data = {"sip_listener": listener}
        loop = asyncio.get_running_loop()
        started = loop.time()
        learn(hass, entry, entry_data, const.doors_with_ring_station(entry.data, "1001"))

        async def end_call():
            await asyncio.sleep(0.1)
            listener.has_calls_in_progress = False

        await asyncio.gather(end_call(), _drain(hass, entry))
        return hass, started

    hass, started = asyncio.run(scenario())
    assert len(hass.reloads) == 1
    assert hass.reloads[0][1] - started >= 0.1


def test_reload_is_not_held_forever_by_a_stuck_call():
    namespace, _ = _learn_helper()
    namespace["_LEARNED_DOOR_RELOAD_MAX_WAIT"] = 0.05
    learn = namespace["_learn_door_from_ring"]

    async def scenario():
        hass = _FakeHass()
        entry = _entry(_entry_data())
        entry_data = {"intercom_dialer": types.SimpleNamespace(in_call=True)}
        learn(hass, entry, entry_data, const.doors_with_ring_station(entry.data, "1001"))
        await asyncio.wait_for(_drain(hass, entry), timeout=2)
        return hass

    assert len(asyncio.run(scenario()).reloads) == 1


def test_ring_handler_learns_before_it_names_the_station():
    """The first ring already reports the learned door's name."""
    source = (_PKG_DIR / "__init__.py").read_text(encoding="utf-8")
    handler = source[source.index("def _on_ring(") :]
    handler = handler[: handler.index("payload = {")]
    assert "doors_with_ring_station(entry.data, station_id)" in handler
    assert handler.index("_learn_door_from_ring(") < handler.index(
        "station = door_names.get(station_id"
    )


def test_ring_only_stream_session_never_falls_back_to_outbound_dial():
    intercom = _load("intercom_dialer")
    media = _load("media_pipeline")

    dial_calls = []

    class _FakeDialer:
        async def dial(self, *args, **kwargs):
            dial_calls.append((args, kwargs))
            raise AssertionError("ring-only stream must not dial outbound")

    class _EmptyListener:
        def pending_call_for_station(self, station_id):
            return False

        async def accept_pending_call(self, **kwargs):
            return None

    session = media.StreamSession(
        dialer=_FakeDialer(),
        door=intercom.Door("Door (100000001)", f"sip:100000001@{DOMAIN}", station_id="100000001"),
        gateway_host="127.0.0.1",
        incoming_listener=_EmptyListener(),
        may_dial=lambda: False,
    )
    with pytest.raises(intercom.GatewayBusyError, match="not dialing"):
        asyncio.run(session.open())
    assert dial_calls == []


def test_acl_local_id_is_redacted_in_logs():
    redaction = sys.modules[f"{_PACKAGE}.redaction"]
    rendered = repr(redaction.redact_log_value({const.CONF_ACL_LOCAL_ID: "secret-panel-id"}))
    assert "secret-panel-id" not in rendered
