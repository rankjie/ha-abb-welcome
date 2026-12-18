"""Binary sensor platform for ABB Welcome — realtime ring detection."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.event import async_call_later

from .const import DOMAIN
from .device import gateway_device_info
from .redaction import get_redacting_logger

_LOGGER = get_redacting_logger(__name__)

# Keep the existing notification pulse independent of the SIP ring duration.
RING_HOLD_SECONDS = 5.0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the realtime ring binary_sensor."""
    from .smartap import is_smartap_entry

    if is_smartap_entry(entry.data):
        from .smartap_entities import async_setup_smartap_binary_sensors

        await async_setup_smartap_binary_sensors(hass, entry, async_add_entities)
        return
    data = hass.data[DOMAIN][entry.entry_id]
    if "sip_listener" not in data:
        return
    gateway_uuid = entry.data.get("gateway_uuid", "unknown")
    sensor = ABBWelcomeRingingSensor(gateway_uuid, gateway_device_info(entry.data))
    data["ringing_sensor"] = sensor
    sensor.async_on_remove(lambda: data.pop("ringing_sensor", None))
    async_add_entities([sensor])


class ABBWelcomeRingingSensor(BinarySensorEntity):
    """Momentary ON state when an INVITE arrives from the gateway.

    Stays on for :data:`RING_HOLD_SECONDS` after each ring so HomeKit /
    Lovelace cards have time to render the change.  Re-rings while still
    ON simply restart the timer.
    """

    _attr_has_entity_name = True
    _attr_name = "Intercom Ringing"
    _attr_icon = "mdi:bell-ring"
    _attr_device_class = BinarySensorDeviceClass.OCCUPANCY

    def __init__(self, gateway_uuid: str, device_info) -> None:
        self._attr_unique_id = f"{gateway_uuid}_ringing"
        self._attr_device_info = device_info
        self._attr_is_on = False
        self._caller: dict[str, Any] = {}
        self._cancel_off: Any = None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return dict(self._caller)

    @callback
    def trigger_ring(self, caller: dict[str, Any]) -> None:
        """Mark the sensor ON for RING_HOLD_SECONDS, then return to OFF."""
        if self.hass is None:
            return
        self._caller = {**caller, "ring_status": "ringing"}
        self._attr_is_on = True
        self.async_write_ha_state()

        if self._cancel_off is not None:
            self._cancel_off()
            self._cancel_off = None

        @callback
        def _turn_off(_now: Any) -> None:
            self._attr_is_on = False
            self._cancel_off = None
            self.async_write_ha_state()

        self._cancel_off = async_call_later(
            self.hass, RING_HOLD_SECONDS, _turn_off
        )

    @callback
    def end_ring(self, call_id: str, status: str) -> None:
        """Ignore a late result for an earlier ring."""
        if self.hass is None or self._caller.get("call_id") != call_id:
            return
        self._caller["ring_status"] = status
        self.async_write_ha_state()

    async def async_will_remove_from_hass(self) -> None:
        if self._cancel_off is not None:
            self._cancel_off()
            self._cancel_off = None
        await super().async_will_remove_from_hass()
