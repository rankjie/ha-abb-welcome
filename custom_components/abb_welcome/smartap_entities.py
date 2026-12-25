"""Home Assistant side of the Smart Access Point local API profile.

The runtime lives in ``entry.runtime_data``. An entry with a SIP account also
gets a ``hass.data[DOMAIN]`` bucket with what the shared camera code reads:
the SIP listener and the streaming gates, so a camera can preview the ring.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import timedelta
from functools import partial
import time
from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.components.button import ButtonEntity
from homeassistant.components.event import EventDeviceClass, EventEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory, Platform
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import (
    ConfigEntryAuthFailed,
    ConfigEntryNotReady,
    HomeAssistantError,
)
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.dispatcher import (
    async_dispatcher_connect,
    async_dispatcher_send,
)
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.event import async_call_later, async_track_time_interval
from homeassistant.helpers.start import async_at_start

from .binary_sensor import RING_HOLD_SECONDS
from .const import (
    CONF_GATEWAY_IP,
    CONF_SMARTAP_PASSWORD,
    CONF_SMARTAP_PORT,
    CONF_SMARTAP_USERNAME,
    DOMAIN,
)
from .door_call import signal_door_call
from .redaction import get_redacting_logger
from .streaming_state import (
    ARM_REASON_RING,
    RING_ARM_SECONDS,
    arm,
    disarm,
    end_ring,
    set_pickup_allowed,
    set_preview_before_answer,
)
from .smartap import (
    DEFAULT_SMARTAP_PORT,
    HEARTBEAT_SECONDS,
    SMARTAP_SIP_TRANSPORT,
    OutdoorStation,
    SmartApClient,
    call_details,
    lock_released,
    outdoor_stations,
    sip_credentials,
    sip_ring_station,
    sip_server,
    smartap_firmware,
)

_LOGGER = get_redacting_logger(__name__)

SMARTAP_PLATFORMS = [
    Platform.BINARY_SENSOR,
    Platform.BUTTON,
    Platform.CAMERA,
    Platform.EVENT,
]
FIRST_CONFIG_TIMEOUT = 15.0
EVENT_RING = f"{DOMAIN}_ring"


@dataclass
class SmartApRuntime:
    """Connection and model of one Smart Access Point entry."""

    client: SmartApClient
    stations: list[OutdoorStation]
    firmware: str = ""
    connected: bool = False
    # Set when a SIP account is configured: rings then come from SIP, and the
    # API's call notification (sent only when the call ends) is not a ring.
    sip_listener: Any = None
    # The camera's door; a ring sets its station_id to the calling SIP account.
    camera_door: Any = None
    # The SIP server rejected the SIP account: the API's report is the ring again.
    sip_auth_rejected: bool = False


def signal_updates(entry_id: str) -> str:
    return f"{DOMAIN}_smartap_updates_{entry_id}"


def signal_connection(entry_id: str) -> str:
    return f"{DOMAIN}_smartap_connection_{entry_id}"


def signal_sip_ring(entry_id: str) -> str:
    return f"{DOMAIN}_smartap_sip_ring_{entry_id}"


def signal_sip_ring_end(entry_id: str) -> str:
    return f"{DOMAIN}_smartap_sip_ring_end_{entry_id}"


def signal_sip_state(entry_id: str) -> str:
    return f"{DOMAIN}_smartap_sip_state_{entry_id}"


def _sip_issue_id(entry_id: str) -> str:
    return f"smartap_sip_auth_{entry_id}"


class _LoginRefused(Exception):
    """The Smart AP refused the MQTT login; ``auth`` = wrong user or password."""

    def __init__(self, auth: bool) -> None:
        super().__init__("login refused")
        self.auth = auth


async def async_setup_smartap_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Connect to the local API, read the model and create the entities."""
    loop = hass.loop
    first_config: asyncio.Future = loop.create_future()

    @callback
    def _config(config: dict[str, Any]) -> None:
        runtime: SmartApRuntime | None = getattr(entry, "runtime_data", None)
        if not first_config.done():
            first_config.set_result(config)
        if runtime is None:
            return
        # Every configuration response carries the current output values;
        # hand them out as updates so the states are right after a reconnect.
        updates: list[tuple[str, object]] = []
        for station in outdoor_stations(config):
            if station.lock_state_path is not None and station.lock_state is not None:
                updates.append((station.lock_state_path, int(station.lock_state)))
        if updates:
            async_dispatcher_send(hass, signal_updates(entry.entry_id), updates)

    @callback
    def _updates(updates: list[tuple[str, object]]) -> None:
        async_dispatcher_send(hass, signal_updates(entry.entry_id), updates)

    @callback
    def _connection(up: bool) -> None:
        runtime: SmartApRuntime | None = getattr(entry, "runtime_data", None)
        if runtime is not None:
            runtime.connected = up
        async_dispatcher_send(hass, signal_connection(entry.entry_id), up)

    @callback
    def _refused(auth: bool) -> None:
        if not first_config.done():
            first_config.set_exception(_LoginRefused(auth))
        elif auth and getattr(entry, "runtime_data", None) is not None:
            # The password was changed on the Smart AP while running: ask
            # for the new one and stop logging in with the old one.
            entry.async_start_reauth(hass)
            hass.async_add_executor_job(client.stop)

    # Built in the executor: the first paho import reads package metadata from
    # disk, which Home Assistant reports as blocking the event loop.
    client: SmartApClient = await hass.async_add_executor_job(
        partial(
            SmartApClient,
            entry.data[CONF_GATEWAY_IP],
            int(entry.data.get(CONF_SMARTAP_PORT, DEFAULT_SMARTAP_PORT)),
            entry.data[CONF_SMARTAP_USERNAME],
            entry.data[CONF_SMARTAP_PASSWORD],
            on_config=lambda config: loop.call_soon_threadsafe(_config, config),
            on_updates=lambda updates: loop.call_soon_threadsafe(_updates, updates),
            on_connection=lambda up: loop.call_soon_threadsafe(_connection, up),
            on_refused=lambda auth: loop.call_soon_threadsafe(_refused, auth),
        )
    )
    await hass.async_add_executor_job(client.start)
    try:
        config = await asyncio.wait_for(first_config, FIRST_CONFIG_TIMEOUT)
    except BaseException as err:
        # Also on cancellation: paho's thread must not outlive a failed setup.
        await asyncio.shield(hass.async_add_executor_job(client.stop))
        if isinstance(err, _LoginRefused):
            if err.auth:
                # Home Assistant then asks for the password again.
                raise ConfigEntryAuthFailed(
                    "Smart Access Point rejected the API user name or password"
                ) from err
            raise ConfigEntryNotReady(
                "Smart Access Point refused the local API connection"
            ) from err
        if isinstance(err, TimeoutError):
            raise ConfigEntryNotReady(
                "Smart Access Point local API did not answer"
            ) from err
        raise

    runtime = SmartApRuntime(
        client=client,
        stations=outdoor_stations(config),
        firmware=smartap_firmware(config),
        connected=client.connected,
    )
    entry.runtime_data = runtime
    if not runtime.stations:
        _LOGGER.warning(
            "[abb] the Smart AP lists no outdoor station for this API user; "
            "assign the stations to the user in the Smart AP user management"
        )

    credentials = sip_credentials(entry.data, entry.options)
    if credentials is not None:
        # Without SIP there is no bucket, so the SIP services of the other
        # profiles never see an MQTT-only entry.
        hass.data.setdefault(DOMAIN, {})[entry.entry_id] = {}
        # A stream opened during a ring only previews it (183, never 200 OK):
        # answering would stop every other device that rings.
        set_pickup_allowed(hass, entry.entry_id, True)
        set_preview_before_answer(hass, entry.entry_id, True)
        _async_start_sip(hass, entry, runtime, *credentials)

    async def _options_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
        await hass.config_entries.async_reload(entry.entry_id)

    entry.async_on_unload(entry.add_update_listener(_options_updated))

    @callback
    def _heartbeat(_now: Any) -> None:
        # paho's publish takes a lock and writes to the socket.
        hass.async_add_executor_job(client.heartbeat)

    entry.async_on_unload(
        async_track_time_interval(hass, _heartbeat, timedelta(seconds=HEARTBEAT_SECONDS))
    )

    async def _stop(*_args: Any) -> None:
        await hass.async_add_executor_job(client.stop)

    entry.async_on_unload(_stop)
    await hass.config_entries.async_forward_entry_setups(entry, SMARTAP_PLATFORMS)
    return True


def _async_start_sip(
    hass: HomeAssistant,
    entry: ConfigEntry,
    runtime: SmartApRuntime,
    username: str,
    password: str,
) -> None:
    """Register on the SIP server as one more device of the account.

    The listener only answers 100 Trying, so the indoor station and every
    other device registered on the account keep ringing.
    """
    from .sip_listener import SipListener

    host, port = sip_server(entry.data, entry.options)

    @callback
    def _on_ring(call: Any) -> None:
        station = sip_ring_station(runtime.stations)
        if station is not None and runtime.camera_door is not None:
            runtime.camera_door.station_id = call.caller_user
            arm(
                hass,
                entry.entry_id,
                reason=ARM_REASON_RING,
                duration=RING_ARM_SECONDS,
                station_id=call.caller_user,
                ring_call_id=call.call_id,
            )
        async_dispatcher_send(
            hass,
            signal_sip_ring(entry.entry_id),
            station.serial if station is not None else None,
            {"caller_user": call.caller_user, "call_id": call.call_id},
        )
        # After the arm: the ring-only camera reads both.
        async_dispatcher_send(hass, signal_door_call(entry.entry_id))

    @callback
    def _on_ring_end(call_id: str, status: str) -> None:
        end_ring(hass, entry.entry_id, call_id, status)
        async_dispatcher_send(
            hass, signal_sip_ring_end(entry.entry_id), call_id, status
        )

    @callback
    def _on_auth_rejected() -> None:
        # The local API keeps working; the options hold the SIP account.
        runtime.sip_auth_rejected = True
        ir.async_create_issue(
            hass,
            DOMAIN,
            _sip_issue_id(entry.entry_id),
            is_fixable=False,
            severity=ir.IssueSeverity.ERROR,
            translation_key="smartap_sip_auth",
            translation_placeholders={"entry": entry.title, "account": username},
        )

    @callback
    def _on_state_change(_state: str) -> None:
        async_dispatcher_send(hass, signal_sip_state(entry.entry_id))

    listener = SipListener(
        host,
        username,
        password,
        host,
        port=port,
        transport=SMARTAP_SIP_TRANSPORT,
        on_ring=_on_ring,
        on_ring_end=_on_ring_end,
        on_state_change=_on_state_change,
        on_auth_rejected=_on_auth_rejected,
    )
    runtime.sip_listener = listener
    hass.data[DOMAIN][entry.entry_id]["sip_listener"] = listener

    @callback
    def _start(_hass: HomeAssistant) -> None:
        listener.start(_hass)

    entry.async_on_unload(async_at_start(hass, _start))

    async def _stop_listener(*_args: Any) -> None:
        await listener.stop()

    entry.async_on_unload(_stop_listener)


async def async_unload_smartap_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    unloaded = await hass.config_entries.async_unload_platforms(entry, SMARTAP_PLATFORMS)
    if unloaded:
        # A reload with the same wrong SIP password raises it again.
        ir.async_delete_issue(hass, DOMAIN, _sip_issue_id(entry.entry_id))
    if unloaded and entry.entry_id in hass.data.get(DOMAIN, {}):
        disarm(hass, entry.entry_id)
        hass.data[DOMAIN].pop(entry.entry_id, None)
    return unloaded


def _station_device_info(station: OutdoorStation) -> DeviceInfo:
    return DeviceInfo(
        identifiers={(DOMAIN, station.serial)},
        name=station.name,
        manufacturer="ABB / Busch-Jaeger",
        model="Outdoor station",
        serial_number=station.serial,
    )


class _SmartApEntity:
    """Shared availability for entities of one Smart AP entry."""

    _attr_has_entity_name = True

    def __init__(self, entry: ConfigEntry, station: OutdoorStation) -> None:
        self._entry = entry
        self._station = station
        self._attr_device_info = _station_device_info(station)

    @property
    def _runtime(self) -> SmartApRuntime:
        return self._entry.runtime_data

    @property
    def available(self) -> bool:
        return self._runtime.connected

    async def _async_listen(self) -> None:
        self.async_on_remove(
            async_dispatcher_connect(
                self.hass, signal_updates(self._entry.entry_id), self._handle_updates
            )
        )
        self.async_on_remove(
            async_dispatcher_connect(
                self.hass,
                signal_connection(self._entry.entry_id),
                self._handle_connection,
            )
        )

    @callback
    def _handle_connection(self, _up: bool) -> None:
        self.async_write_ha_state()

    @callback
    def _handle_updates(self, updates: list[tuple[str, object]]) -> None:
        """Override to react to datapoint changes."""

    def _api_rings(self, updates: list[tuple[str, object]]) -> list[dict[str, object]]:
        """Call notifications of this station from the local API.

        The Smart AP sends them only when the call has ended, so they are not
        used as rings when SIP rings can be assigned to this station.
        """
        runtime = self._runtime
        if (
            runtime.sip_listener is not None
            and not runtime.sip_auth_rejected
            and sip_ring_station(runtime.stations) is not None
        ):
            return []
        path = self._station.call_path
        rings = []
        for update_path, value in updates:
            details = call_details(value) if update_path == path else None
            if details is not None:
                rings.append(details)
        return rings

    async def _async_listen_rings(self) -> None:
        await self._async_listen()
        self.async_on_remove(
            async_dispatcher_connect(
                self.hass, signal_sip_ring(self._entry.entry_id), self._handle_sip_ring
            )
        )

    @callback
    def _handle_sip_ring(self, station_serial: str | None, details: dict[str, object]) -> None:
        if station_serial == self._station.serial:
            self._ring(details, "smartap_sip")

    @callback
    def _ring(self, details: dict[str, object], source: str) -> None:
        """Override to react to a ring."""


class SmartApOpenDoorButton(_SmartApEntity, ButtonEntity):
    """Releases the outdoor station's default lock."""

    _attr_name = "Open door"
    _attr_icon = "mdi:door-open"

    def __init__(self, entry: ConfigEntry, station: OutdoorStation) -> None:
        super().__init__(entry, station)
        self._attr_unique_id = f"{station.serial}_open_door"

    async def async_added_to_hass(self) -> None:
        await self._async_listen()

    async def async_press(self) -> None:
        path = self._station.open_path
        if path is None or not await self.hass.async_add_executor_job(
            self._runtime.client.set_datapoint, path, 1
        ):
            raise HomeAssistantError("Smart Access Point local API is not connected")


class SmartApLockSensor(_SmartApEntity, BinarySensorEntity):
    """On while the outdoor station reports its default lock as released."""

    _attr_name = "Door lock"
    _attr_device_class = BinarySensorDeviceClass.LOCK

    def __init__(self, entry: ConfigEntry, station: OutdoorStation) -> None:
        super().__init__(entry, station)
        self._attr_unique_id = f"{station.serial}_door_lock"
        self._attr_is_on = station.lock_state

    async def async_added_to_hass(self) -> None:
        await self._async_listen()

    @callback
    def _handle_updates(self, updates: list[tuple[str, object]]) -> None:
        path = self._station.lock_state_path
        for update_path, value in updates:
            if update_path == path:
                state = lock_released(value)
                if state is not None:
                    self._attr_is_on = state
                    self.async_write_ha_state()


class SmartApRingingSensor(_SmartApEntity, BinarySensorEntity):
    """On for a few seconds after each ring, like the SIP ringing sensor."""

    _attr_name = "Ringing"
    _attr_icon = "mdi:bell-ring"
    _attr_device_class = BinarySensorDeviceClass.OCCUPANCY

    def __init__(self, entry: ConfigEntry, station: OutdoorStation) -> None:
        super().__init__(entry, station)
        self._attr_unique_id = f"{station.serial}_ringing"
        self._attr_is_on = False
        self._details: dict[str, object] = {}
        self._cancel_off: Any = None

    @property
    def extra_state_attributes(self) -> dict[str, object]:
        return dict(self._details)

    async def async_added_to_hass(self) -> None:
        await self._async_listen_rings()
        self.async_on_remove(
            async_dispatcher_connect(
                self.hass,
                signal_sip_ring_end(self._entry.entry_id),
                self._handle_sip_ring_end,
            )
        )

    @callback
    def _handle_updates(self, updates: list[tuple[str, object]]) -> None:
        for details in self._api_rings(updates):
            self._ring(details, "smartap_local_api")

    @callback
    def _handle_sip_ring_end(self, call_id: str, status: str) -> None:
        """Ignore a late result for an earlier ring."""
        if self._details.get("call_id") != call_id:
            return
        self._details["ring_status"] = status
        self.async_write_ha_state()

    @callback
    def _ring(self, details: dict[str, object], source: str) -> None:
        self._details = {**details, "source": source}
        if source == "smartap_sip":
            # The intercom card shows the ring until this changes; the
            # API's report comes after the call and has no end.
            self._details["ring_status"] = "ringing"
        self._attr_is_on = True
        self.async_write_ha_state()
        if self._cancel_off is not None:
            self._cancel_off()
        self._cancel_off = async_call_later(self.hass, RING_HOLD_SECONDS, self._turn_off)

    @callback
    def _turn_off(self, _now: Any) -> None:
        self._cancel_off = None
        self._attr_is_on = False
        self.async_write_ha_state()

    async def async_will_remove_from_hass(self) -> None:
        if self._cancel_off is not None:
            self._cancel_off()
            self._cancel_off = None
        await super().async_will_remove_from_hass()


class SmartApRingInProgressSensor(_SmartApEntity, BinarySensorEntity):
    """On from a SIP ring until that call stops ringing for Home Assistant."""

    _attr_name = "Ring in progress"
    _attr_icon = "mdi:bell-ring-outline"
    _attr_device_class = BinarySensorDeviceClass.OCCUPANCY

    def __init__(self, entry: ConfigEntry, station: OutdoorStation) -> None:
        super().__init__(entry, station)
        # Not ``_ringing``: the intercom card picks the ring sensor by that end.
        self._attr_unique_id = f"{station.serial}_ring_in_progress"
        self._attr_is_on = False
        self._details: dict[str, object] = {}

    @property
    def extra_state_attributes(self) -> dict[str, object]:
        return dict(self._details)

    async def async_added_to_hass(self) -> None:
        await self._async_listen_rings()
        self.async_on_remove(
            async_dispatcher_connect(
                self.hass,
                signal_sip_ring_end(self._entry.entry_id),
                self._handle_sip_ring_end,
            )
        )

    @callback
    def _ring(self, details: dict[str, object], source: str) -> None:
        # The API's report comes after the call, so it never starts a ring here.
        if source != "smartap_sip":
            return
        self._details = {**details, "ring_status": "ringing"}
        self._attr_is_on = True
        self.async_write_ha_state()

    @callback
    def _handle_sip_ring_end(self, call_id: str, status: str) -> None:
        if self._details.get("call_id") != call_id:
            return
        self._details["ring_status"] = status
        self._attr_is_on = False
        self.async_write_ha_state()


class _SmartApConnectionSensor(BinarySensorEntity):
    """A connection of the entry, on the Smart AP's own device.

    Always available: it has to show the loss that makes the others unavailable.
    """

    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, entry: ConfigEntry, key: str, signal: str) -> None:
        serial = entry.data["gateway_uuid"]
        self._runtime: SmartApRuntime = entry.runtime_data
        self._signal = signal
        self._attr_unique_id = f"{serial}_{key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, serial)},
            name="Smart Access Point",
            manufacturer="ABB / Busch-Jaeger",
            model="Smart Access Point",
            serial_number=serial,
            sw_version=self._runtime.firmware or None,
        )

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(
            async_dispatcher_connect(self.hass, self._signal, self._handle_change)
        )

    @callback
    def _handle_change(self, *_args: Any) -> None:
        self.async_write_ha_state()


class SmartApApiConnectionSensor(_SmartApConnectionSensor):
    """On while the local API (MQTT) is connected."""

    _attr_name = "Local API connection"

    def __init__(self, entry: ConfigEntry) -> None:
        super().__init__(entry, "api_connection", signal_connection(entry.entry_id))

    @property
    def is_on(self) -> bool:
        return self._runtime.connected


class SmartApSipConnectionSensor(_SmartApConnectionSensor):
    """On while Home Assistant is registered on the SIP server."""

    _attr_name = "SIP connection"

    def __init__(self, entry: ConfigEntry) -> None:
        super().__init__(entry, "sip_connection", signal_sip_state(entry.entry_id))

    @property
    def is_on(self) -> bool:
        return self._runtime.sip_listener.state == "registered"


class SmartApDoorbellEvent(_SmartApEntity, EventEntity):
    """Doorbell event per ring; also fires ``abb_welcome_ring`` on the bus."""

    _attr_name = "Doorbell"
    _attr_device_class = EventDeviceClass.DOORBELL
    _attr_event_types = ["ring"]

    def __init__(self, entry: ConfigEntry, station: OutdoorStation) -> None:
        super().__init__(entry, station)
        self._attr_unique_id = f"{station.serial}_doorbell"

    async def async_added_to_hass(self) -> None:
        await self._async_listen_rings()

    @callback
    def _handle_updates(self, updates: list[tuple[str, object]]) -> None:
        for details in self._api_rings(updates):
            self._ring(details, "smartap_local_api")

    @callback
    def _ring(self, details: dict[str, object], source: str) -> None:
        self._trigger_event("ring", {**details, "source": source})
        self.async_write_ha_state()
        self.hass.bus.async_fire(
            EVENT_RING,
            {
                "station_id": self._station.serial,
                "station": self._station.name,
                "station_name": self._station.name,
                "received_at": time.time(),
                "source": source,
                **details,
            },
        )


async def async_setup_smartap_binary_sensors(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    entities: list[BinarySensorEntity] = [SmartApApiConnectionSensor(entry)]
    if entry.runtime_data.sip_listener is not None:
        entities.append(SmartApSipConnectionSensor(entry))
    sip_station = (
        sip_ring_station(entry.runtime_data.stations)
        if entry.runtime_data.sip_listener is not None
        else None
    )
    for station in entry.runtime_data.stations:
        if station.lock_state_path is not None:
            entities.append(SmartApLockSensor(entry, station))
        if station.call_path is not None or entry.runtime_data.sip_listener is not None:
            entities.append(SmartApRingingSensor(entry, station))
        if station is sip_station:
            entities.append(SmartApRingInProgressSensor(entry, station))
    async_add_entities(entities)


async def async_setup_smartap_buttons(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    async_add_entities(
        SmartApOpenDoorButton(entry, station)
        for station in entry.runtime_data.stations
        if station.open_path is not None
    )


async def async_setup_smartap_events(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    async_add_entities(
        SmartApDoorbellEvent(entry, station)
        for station in entry.runtime_data.stations
        if station.call_path is not None or entry.runtime_data.sip_listener is not None
    )

