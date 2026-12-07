"""Door calls for stations that accept media and unlocks only during one.

An M2240x Wi-Fi indoor station without an IP gateway rejects a call that HA
starts. Its doors (learned from rings) can stream or open only while the
door rings or while HA holds the call it answered, so their entities follow
that call instead of offering controls that cannot work.
"""

from __future__ import annotations

from datetime import timedelta

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.dispatcher import async_dispatcher_connect

from .const import DOMAIN

DOOR_CALL_POLL_INTERVAL = timedelta(seconds=1)


def signal_door_call(entry_id: str) -> str:
    """Dispatcher signal sent when a door call starts for this entry."""
    return f"{DOMAIN}_door_call_{entry_id}"


def door_call_active(hass: HomeAssistant, entry_id: str, station_id: str) -> bool:
    """Return whether this station rings or is in a call with HA."""
    station_id = str(station_id or "").strip()
    if hass is None or not station_id:
        return False
    data = hass.data.get(DOMAIN, {}).get(entry_id, {})
    listener = data.get("sip_listener")
    if listener is not None and listener.has_call_with_station(station_id):
        return True
    dialer = data.get("intercom_dialer")
    return dialer is not None and dialer.in_call_with(station_id)


class DoorCallStateMixin:
    """Refresh an entity while its door call lasts, then once after it ends."""

    _door_call_entry_id: str = ""
    _door_call_unsub_poll = None

    def _door_call_station_id(self) -> str:
        raise NotImplementedError

    @property
    def door_call_is_active(self) -> bool:
        return door_call_active(
            self.hass, self._door_call_entry_id, self._door_call_station_id()
        )

    def _track_door_calls(self, entry_id: str) -> None:
        """Start following door calls; call from async_added_to_hass."""
        self._door_call_entry_id = entry_id
        self.async_on_remove(
            async_dispatcher_connect(
                self.hass, signal_door_call(entry_id), self._on_door_call_started
            )
        )
        self.async_on_remove(self._stop_door_call_poll)

    @callback
    def _on_door_call_started(self) -> None:
        if not self.door_call_is_active:
            return
        self.async_write_ha_state()
        if self._door_call_unsub_poll is None:
            from homeassistant.helpers.event import async_track_time_interval

            self._door_call_unsub_poll = async_track_time_interval(
                self.hass, self._door_call_tick, DOOR_CALL_POLL_INTERVAL
            )

    @callback
    def _door_call_tick(self, _now=None) -> None:
        if self.door_call_is_active:
            return
        self._stop_door_call_poll()
        self._on_door_call_ended()

    @callback
    def _on_door_call_ended(self) -> None:
        self.async_write_ha_state()

    @callback
    def _stop_door_call_poll(self) -> None:
        if self._door_call_unsub_poll is not None:
            self._door_call_unsub_poll()
            self._door_call_unsub_poll = None
