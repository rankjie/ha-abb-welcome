"""Focused tests for ABB Welcome event entity history handling."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import types
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "abb_welcome"
_PACKAGE = "abb_event_test"


def _load_event_module():
    homeassistant = types.ModuleType("homeassistant")
    components = types.ModuleType("homeassistant.components")
    event_component = types.ModuleType("homeassistant.components.event")
    config_entries = types.ModuleType("homeassistant.config_entries")
    core = types.ModuleType("homeassistant.core")
    helpers = types.ModuleType("homeassistant.helpers")
    entity_platform = types.ModuleType("homeassistant.helpers.entity_platform")

    class EventEntity:
        def async_write_ha_state(self) -> None:
            if not hasattr(self, "published"):
                self.published = []
            self.published.append(self.triggered_events[-1][1]["event_id"])

        def async_on_remove(self, remove) -> None:
            self.remove = remove

        def _trigger_event(self, event_type, event_attributes=None) -> None:
            if not hasattr(self, "triggered_events"):
                self.triggered_events = []
            self.triggered_events.append((event_type, event_attributes))

    event_component.EventEntity = EventEntity
    config_entries.ConfigEntry = object
    core.HomeAssistant = object
    core.callback = lambda function: function
    entity_platform.AddEntitiesCallback = object

    sys.modules["homeassistant"] = homeassistant
    sys.modules["homeassistant.components"] = components
    sys.modules["homeassistant.components.event"] = event_component
    sys.modules["homeassistant.config_entries"] = config_entries
    sys.modules["homeassistant.core"] = core
    sys.modules["homeassistant.helpers"] = helpers
    sys.modules["homeassistant.helpers.entity_platform"] = entity_platform

    package = types.ModuleType(_PACKAGE)
    package.__path__ = [str(_PKG_DIR)]
    sys.modules[_PACKAGE] = package

    const = types.ModuleType(f"{_PACKAGE}.const")
    const.DOMAIN = "abb_welcome"
    coordinator = types.ModuleType(f"{_PACKAGE}.coordinator")
    coordinator.ABBWelcomeCoordinator = object
    device = types.ModuleType(f"{_PACKAGE}.device")
    device.gateway_device_info = lambda data: data
    redaction = types.ModuleType(f"{_PACKAGE}.redaction")
    redaction.get_redacting_logger = lambda _name: object()
    sys.modules[const.__name__] = const
    sys.modules[coordinator.__name__] = coordinator
    sys.modules[device.__name__] = device
    sys.modules[redaction.__name__] = redaction

    full_name = f"{_PACKAGE}.event"
    spec = importlib.util.spec_from_file_location(full_name, _PKG_DIR / "event.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[full_name] = module
    spec.loader.exec_module(module)
    return module


def _event(event_id: str, kind: str = "ring"):
    return types.SimpleNamespace(
        event_id=event_id,
        event_type=kind,
        station_id="station-1",
        local_id="local-1",
        local_name="Front door",
        sender="sender-1",
        belongs_to="gateway-1",
        timestamp="2026-08-12T12:00:00Z",
    )


class _Coordinator:
    def __init__(self, events, *, notify_on_add: bool = False) -> None:
        self.data = types.SimpleNamespace(events=list(events), history_loaded=True)
        self.listener = None
        self.notify_on_add = notify_on_add

    def async_add_listener(self, listener):
        self.listener = listener
        if self.notify_on_add:
            listener()
        return lambda: setattr(self, "listener", None)


def test_existing_history_is_not_replayed_and_one_future_event_fires() -> None:
    module = _load_event_module()
    coordinator = _Coordinator(
        [_event("historical-2"), _event("historical-1")],
        notify_on_add=True,
    )
    entity = module.ABBWelcomeEventEntity(
        coordinator,
        "gateway-1",
        [],
        {},
    )

    asyncio.run(entity.async_added_to_hass())
    assert coordinator.listener is not None
    assert getattr(entity, "triggered_events", []) == []

    coordinator.data.events.insert(0, _event("future-1"))
    coordinator.listener()
    assert [event_type for event_type, _ in entity.triggered_events] == ["ring"]
    assert entity.triggered_events[0][1]["event_id"] == "future-1"

    coordinator.listener()
    assert len(entity.triggered_events) == 1


def test_each_new_portal_event_reaches_ha_in_order_and_unload_unsubscribes():
    module = _load_event_module()
    coordinator = _Coordinator([_event("before")])
    entity = module.ABBWelcomeEventEntity(coordinator, "gateway", [], {})
    asyncio.run(entity.async_added_to_hass())
    coordinator.data.events[:0] = [
        _event("end", "call-terminated"),
        _event("photo", "screenshot"),
        _event("start"),
    ]
    coordinator.listener()
    coordinator.listener()
    assert entity.published == ["start", "end"]
    entity.remove()
    assert coordinator.listener is None


def test_first_successful_poll_after_an_outage_does_not_replay_history():
    module = _load_event_module()
    coordinator = _Coordinator([])
    coordinator.data.history_loaded = False
    entity = module.ABBWelcomeEventEntity(coordinator, "gateway", [], {})
    asyncio.run(entity.async_added_to_hass())
    coordinator.listener()
    coordinator.data.history_loaded = True
    coordinator.data.events.append(_event("historical"))
    coordinator.listener()
    coordinator.data.events.insert(0, _event("new"))
    coordinator.listener()
    assert [attrs["event_id"] for _, attrs in entity.triggered_events] == ["new"]


def test_first_ring_after_a_successful_empty_poll_is_published():
    module = _load_event_module()
    coordinator = _Coordinator([])
    entity = module.ABBWelcomeEventEntity(coordinator, "gateway", [], {})
    asyncio.run(entity.async_added_to_hass())
    coordinator.data.events.append(_event("first"))
    coordinator.listener()
    assert entity.published == ["first"]


def test_delayed_outcome_between_known_events_is_published_once_without_old_history():
    module = _load_event_module()
    coordinator = _Coordinator([_event("baseline")])
    entity = module.ABBWelcomeEventEntity(coordinator, "gateway", [], {})
    asyncio.run(entity.async_added_to_hass())
    coordinator.data.events[:0] = [_event("end", "call-terminated"), _event("ring")]
    coordinator.listener()
    coordinator.data.events.insert(1, _event("answered", "call-answered"))
    coordinator.data.events.append(_event("older"))
    coordinator.listener()
    coordinator.listener()
    assert entity.published == ["ring", "end", "answered"]
