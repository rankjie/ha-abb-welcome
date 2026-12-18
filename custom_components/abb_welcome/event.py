"""Event entity for ABB Welcome intercom events.

Fires HA events when the gateway reports rings, door opens, calls, etc.
These show up in the HA logbook and can trigger automations.
"""

from __future__ import annotations

from homeassistant.components.event import EventEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN
from .coordinator import ABBWelcomeCoordinator
from .device import gateway_device_info
from .redaction import get_redacting_logger

_LOGGER = get_redacting_logger(__name__)

EVENT_TYPES = [
    "ring",
    "door-open",
    "call-answered",
    "call-terminated",
    "call-missed",
    "call-surveillance",
    "light",
    "screenshot",
]


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up ABB Welcome event entities from a config entry."""
    from .smartap import is_smartap_entry

    if is_smartap_entry(entry.data):
        from .smartap_entities import async_setup_smartap_events

        await async_setup_smartap_events(hass, entry, async_add_entities)
        return
    data = hass.data[DOMAIN][entry.entry_id]
    coordinator: ABBWelcomeCoordinator = data.get("coordinator")
    gateway_uuid = entry.data.get("gateway_uuid", "unknown")
    device_info = gateway_device_info(entry.data)
    entities: list[EventEntity] = [
        ABBWelcomeFloorCallEntity(data, gateway_uuid, device_info)
    ]
    if coordinator and coordinator.has_certs:
        entities.append(
            ABBWelcomeEventEntity(
                coordinator,
                gateway_uuid,
                entry.data.get("doors", []) or [],
                device_info,
            )
        )
    async_add_entities(entities)


class ABBWelcomeFloorCallEntity(EventEntity):
    """Fires when the floor-call button at the apartment door is pressed.

    The gateway reports the press to registered app clients as a SIP
    MESSAGE, which the SIP listener hands to ``level_push_handler``.
    """

    _attr_has_entity_name = True
    _attr_name = "Floor call"
    _attr_icon = "mdi:bell-ring-outline"
    _attr_event_types = ["pressed"]

    def __init__(self, entry_data: dict, gateway_uuid: str, device_info) -> None:
        self._entry_data = entry_data
        self._attr_unique_id = f"{gateway_uuid}_floor_call"
        self._attr_device_info = device_info

    async def async_added_to_hass(self) -> None:
        self._entry_data["level_push_handler"] = self._handle_press

    async def async_will_remove_from_hass(self) -> None:
        if self._entry_data.get("level_push_handler") == self._handle_press:
            self._entry_data.pop("level_push_handler")

    @callback
    def _handle_press(self) -> None:
        self._trigger_event("pressed")
        self.async_write_ha_state()


class ABBWelcomeEventEntity(EventEntity):
    """Event entity that fires on intercom activity."""

    _attr_has_entity_name = True
    _attr_name = "Intercom"
    _attr_icon = "mdi:bell-ring"
    _attr_event_types = EVENT_TYPES

    def __init__(
        self,
        coordinator: ABBWelcomeCoordinator,
        gateway_uuid: str,
        doors: list[dict],
        device_info,
    ) -> None:
        self._coordinator = coordinator
        self._station_names = {
            str(door.get("station_id", "")).strip(): str(
                door.get("name") or door.get("station_id") or ""
            )
            for door in doors
            if str(door.get("station_id", "")).strip()
        }
        self._attr_unique_id = f"{gateway_uuid}_intercom_events"
        self._attr_device_info = device_info
        self._baseline_id: str | None = None
        self._seen_ids: set[str] = set()

    async def async_added_to_hass(self) -> None:
        self._handle_update()
        self.async_on_remove(self._coordinator.async_add_listener(self._handle_update))

    @callback
    def _handle_update(self) -> None:
        data = self._coordinator.data
        if not data or not data.history_loaded:
            return
        # A failed startup poll has no baseline. The first successful page
        # is existing history, even if it arrives after the entity was added.
        if self._baseline_id is None:
            self._baseline_id = data.events[0].event_id if data.events else ""
            return

        # A delayed answer can sort between a ring and a termination already
        # reported. Remember the IDs in the coordinator's bounded window.
        pending = []
        seen_ids = set()
        for evt in data.events:
            if evt.event_id == self._baseline_id:
                break
            seen_ids.add(evt.event_id)
            if evt.event_id not in self._seen_ids and evt.event_type != "screenshot":
                pending.append(evt)

        for evt in reversed(pending):
            station = evt.local_name or self._station_names.get(evt.station_id, "")
            label = evt.event_type.replace("-", " ").title()

            self._trigger_event(
                evt.event_type,
                {
                    "event_type": evt.event_type,
                    "event_label": label,
                    "station": station,
                    "station_name": station,
                    "station_id": evt.station_id,
                    "local_id": evt.local_id,
                    "local_name": evt.local_name,
                    "sender": evt.sender,
                    "belongs_to": evt.belongs_to,
                    "timestamp": evt.timestamp,
                    "event_id": evt.event_id,
                },
            )
            self.async_write_ha_state()

        self._seen_ids = seen_ids
