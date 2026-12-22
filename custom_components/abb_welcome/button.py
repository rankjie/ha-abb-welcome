"""Button platform for ABB Welcome door unlock."""

from functools import partial

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_registry import async_get as async_get_entity_registry
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN, door_requires_ring, learns_doors_from_ring
from .coordinator import ABBWelcomeCoordinator
from .device import gateway_device_info
from .door_call import DoorCallStateMixin
from .redaction import get_redacting_logger

_LOGGER = get_redacting_logger(__name__)


def _door_can_unlock(door: dict) -> bool:
    """Return whether this station should expose a door-open button."""
    if door.get("can_unlock") is False:
        return False
    station_type = str(door.get("type", "")).strip()
    return not station_type or station_type == "1"


def _door_station_key(door: dict) -> str:
    station_id = str(door.get("station_id", "")).strip()
    if station_id:
        return station_id

    body = str(door.get("body", "")).strip()
    if body.startswith("b:"):
        return body.split(":", 1)[1].strip()

    address = str(door.get("address", "")).strip()
    if address.startswith("sip:") and "@" in address:
        return address.split(":", 1)[1].split("@", 1)[0]

    return door.get("name", "door")


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up ABB Welcome door buttons from a config entry."""
    from .smartap import is_smartap_entry

    if is_smartap_entry(entry.data):
        from .smartap_entities import async_setup_smartap_buttons

        await async_setup_smartap_buttons(hass, entry, async_add_entities)
        return
    data = hass.data[DOMAIN][entry.entry_id]
    sip_client = data["sip_client"]
    coordinator: ABBWelcomeCoordinator | None = data.get("coordinator")
    gateway_uuid = entry.data.get("gateway_uuid", "unknown")
    device_info = gateway_device_info(entry.data)
    doors = entry.data.get("doors", [])

    entities: list[ButtonEntity] = []
    for door in doors:
        if not _door_can_unlock(door):
            continue
        if door_requires_ring(door):
            entities.append(ABBWelcomeRingOnlyDoorButton(
                sip_client, door, gateway_uuid, entry.entry_id, device_info
            ))
            continue
        entities.append(ABBWelcomeDoorButton(
            sip_client, door, gateway_uuid, entry.entry_id, device_info
        ))
        if door.get("second_lock") is True:
            entities.append(ABBWelcomeDoorButton(
                sip_client, door, gateway_uuid, entry.entry_id, device_info,
                second_lock=True,
            ))
    for relay in entry.data.get("relays", []):
        entities.append(
            ABBWelcomeRelayButton(sip_client, relay, gateway_uuid, device_info)
        )
    if coordinator is not None and coordinator.has_certs:
        entities.append(
            ABBWelcomeRefreshButton(coordinator, gateway_uuid, device_info)
        )
    if learns_doors_from_ring(entry.data):
        pending_unique_id = f"{gateway_uuid}_{PENDING_DOOR_KEY}"
        if not doors:
            entities.append(
                ABBWelcomePendingDoorButton(pending_unique_id, device_info)
            )
        else:
            # The first learned door replaces the placeholder.
            registry = async_get_entity_registry(hass)
            stale = registry.async_get_entity_id("button", DOMAIN, pending_unique_id)
            if stale is not None:
                registry.async_remove(stale)
    async_add_entities(entities)


class ABBWelcomeDoorButton(ButtonEntity):
    """Button to unlock an ABB Welcome door station."""

    _attr_icon = "mdi:door-open"
    _attr_has_entity_name = True

    def __init__(
        self, sip_client, door: dict, gateway_uuid: str, entry_id: str, device_info,
        *, second_lock: bool = False,
    ) -> None:
        self._sip_client = sip_client
        self._entry_id = entry_id
        self._door = door
        self._second_lock = second_lock
        self._attr_name = door["name"]
        self._attr_unique_id = f"{gateway_uuid}_{_door_station_key(door)}"
        if second_lock:
            self._attr_name = f"{door['name']} Second lock"
            self._attr_unique_id += "_second_lock"
        self._attr_device_info = device_info
        self._attr_extra_state_attributes = {
            "config_entry_id": entry_id,
            "station_id": _door_station_key(door),
        }

    async def async_press(self) -> None:
        """Unlock the door."""
        _LOGGER.debug("Unlocking door: %s", self._attr_name)
        body = "a" if self._second_lock else None
        success = await self._unlock_in_active_call(body)
        if success is None and body is None and self._has_incoming_call():
            # The incoming call still occupies the gateway's only call slot
            # after pickup. Only its own station can use a plain MESSAGE here.
            _LOGGER.info("[abb] Unlock pressed during this station's incoming call")
            success = await self.hass.async_add_executor_job(
                partial(self._sip_client.unlock_door, self._door, force_fast=True)
            )
        elif success is None:
            args = (self._door,) if body is None else (self._door, body)
            success = await self.hass.async_add_executor_job(
                self._sip_client.unlock_door, *args
            )
        if not success:
            raise HomeAssistantError(
                f"Failed to unlock door: {self._attr_name}"
            )

    def _has_incoming_call(self) -> bool:
        """Return whether this station is ringing, previewed or answered by HA."""
        listener = self.hass.data[DOMAIN][self._entry_id].get("sip_listener")
        return listener is not None and listener.has_call_with_station(
            self._sip_client.door_station_id(self._door)
        )

    async def _unlock_in_active_call(self, body: str | None) -> bool | None:
        """Unlock over the dialer's call with this station, or None if it has none.

        A door on the INVITE route cannot place its own INVITE while that call
        holds the gateway's only call slot.
        """
        dialer = self.hass.data[DOMAIN][self._entry_id].get("intercom_dialer")
        dtmf = self._sip_client.dtmf_unlock(self._door, body)
        if dtmf is not None:
            if dialer is None:
                return None
            return await dialer.send_active_info(dtmf.station_id, dtmf.info_body)
        message = self._sip_client.invite_route_message(self._door, body)
        if (
            dialer is None
            or message is None
            or not dialer.in_call_with(message.station_id)
        ):
            return None
        return await dialer.send_unlock_message(
            message.station_id, message.target_uri, message.body
        )


class ABBWelcomeRingOnlyDoorButton(DoorCallStateMixin, ABBWelcomeDoorButton):
    """Door button that works only while its door rings or is in a call.

    Its panel rejects a call that HA starts, so outside the door's own call
    the button is unavailable instead of failing on every press. A door the
    unlock strategy opens with a plain MESSAGE (Hybrid's physical default, or
    Fast) needs no call and stays available.
    """

    def __init__(
        self, sip_client, door: dict, gateway_uuid: str, entry_id: str, device_info,
        *, second_lock: bool = False,
    ) -> None:
        super().__init__(
            sip_client, door, gateway_uuid, entry_id, device_info,
            second_lock=second_lock,
        )
        self._door_call_entry_id = entry_id

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self._track_door_calls(self._entry_id)

    def _door_call_station_id(self) -> str:
        return self._sip_client.door_station_id(self._door)

    @property
    def available(self) -> bool:
        return self.door_call_is_active or self._sip_client.opens_without_call(
            self._door
        )

    async def async_press(self) -> None:
        if not self.door_call_is_active:
            if self._sip_client.opens_without_call(self._door):
                success = await self.hass.async_add_executor_job(
                    self._sip_client.unlock_door, self._door
                )
                if not success:
                    raise HomeAssistantError(
                        f"Failed to unlock door: {self._attr_name}"
                    )
                return
            raise HomeAssistantError(
                f"{self._attr_name} opens only while it rings or during its call"
            )
        success = await self._unlock_in_active_call(None)
        if success is None:
            # The plain MESSAGE is what the panel's own unlock key sends
            # during a call; the INVITE route is rejected on these panels.
            success = await self.hass.async_add_executor_job(
                partial(self._sip_client.unlock_door, self._door, force_fast=True)
            )
        if not success:
            raise HomeAssistantError(f"Failed to unlock door: {self._attr_name}")


PENDING_DOOR_KEY = "door_pending_ring"


class ABBWelcomePendingDoorButton(ButtonEntity):
    """Placeholder until a ring teaches HA the first outdoor station."""

    _attr_icon = "mdi:door-closed-lock"
    _attr_has_entity_name = True
    _attr_name = "Open door"

    def __init__(self, unique_id: str, device_info) -> None:
        self._attr_unique_id = unique_id
        self._attr_device_info = device_info

    async def async_press(self) -> None:
        raise HomeAssistantError(
            "No outdoor station discovered yet — ring the doorbell once so the "
            "panel can learn its SIP address, then try again."
        )


class ABBWelcomeRelayButton(ButtonEntity):
    """Button to switch a relay actuator wired to the gateway."""

    _attr_icon = "mdi:electric-switch"
    _attr_has_entity_name = True

    def __init__(self, sip_client, relay: dict, gateway_uuid: str, device_info) -> None:
        self._sip_client = sip_client
        self._address = relay["address"]
        self._attr_name = relay["name"]
        self._attr_unique_id = f"{gateway_uuid}_relay_{self._address}"
        self._attr_device_info = device_info

    async def async_press(self) -> None:
        success = await self.hass.async_add_executor_job(
            self._sip_client.trigger_relay, self._address
        )
        if not success:
            raise HomeAssistantError(f"Failed to switch relay: {self._attr_name}")


class ABBWelcomeRefreshButton(ButtonEntity):
    """Force a portal poll for new events / screenshots.

    The gateway only generates a new screenshot when the doorbell rings, so
    this button cannot make a *fresher* screenshot appear — it just shortens
    the wait between a ring and the entity reflecting it (otherwise the
    coordinator polls every 30 seconds).
    """

    _attr_icon = "mdi:refresh"
    _attr_has_entity_name = True
    _attr_name = "Refresh Events"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(
        self, coordinator: ABBWelcomeCoordinator, gateway_uuid: str, device_info
    ) -> None:
        self._coordinator = coordinator
        self._attr_unique_id = f"{gateway_uuid}_refresh_events"
        self._attr_device_info = device_info

    async def async_press(self) -> None:
        await self._coordinator.async_request_refresh()
