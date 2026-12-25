"""Local MQTT API of the ABB/Busch-Jaeger Welcome IP Smart Access Point.

Wire format from developer.eu.mybuildings.abb.com/wip_local/definition, confirmed
on a Smart Access Point Pro with firmware V6.68:

- MQTT on port 1883 with the user name and password of a Smart AP user that
  has API access. Port 8883 requires a client certificate signed by the Smart
  AP's own CA and is not used here.
- Every topic is below ``wipapi/<user>/``:
  ``configuration/query`` -> ``configuration/response`` (full model),
  ``datapoint/set`` -> ``datapoint/response`` (write one input datapoint),
  ``heartbeat`` -> ``notification`` (changes, while heartbeats keep coming).
- A datapoint is addressed as ``<serial>/chXXXX/idpXXXX`` (input, writable) or
  ``<serial>/chXXXX/odpXXXX`` (output, reported by the device).
- Devices assigned to the API user are listed in ``data.devicelist``; the
  Smart AP itself is in ``data.devices``.

This module does not import Home Assistant, so it can be tested on its own.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
import threading
import time
from typing import Any

from .redaction import get_redacting_logger

_LOGGER = get_redacting_logger(__name__)

# Same value as const.GATEWAY_PROFILE_SMARTAP_LOCAL; kept here so the platform
# modules can check it without importing const.
SMARTAP_PROFILE = "smartap_local"
DEFAULT_SMARTAP_PORT = 1883
# The Smart AP's SIP server; TCP works next to the UDP its own devices use.
SMARTAP_SIP_PORT = 5060
SMARTAP_SIP_TRANSPORT = "tcp"
# The API stops sending notifications without a heartbeat at least every 30 s.
HEARTBEAT_SECONDS = 25.0

# Channel function IDs of an outdoor station, as reported by V6.68.
FUNCTION_DOOR_OPENER = 245
FUNCTION_INCOMING_CALL = 101


class SmartApError(Exception):
    """The Smart Access Point could not be reached or gave no model."""


class SmartApAuthError(SmartApError):
    """The Smart Access Point rejected the user name or password."""


@dataclass(frozen=True, slots=True)
class OutdoorStation:
    """An outdoor station assigned to the API user."""

    serial: str
    name: str
    lock_channel: int | None
    call_channel: int | None
    lock_state: bool | None

    @property
    def open_path(self) -> str | None:
        """Input datapoint that opens the default lock."""
        if self.lock_channel is None:
            return None
        return datapoint_path(self.serial, self.lock_channel, 0, output=False)

    @property
    def lock_state_path(self) -> str | None:
        """Output datapoint that reports the default lock (1 = released)."""
        if self.lock_channel is None:
            return None
        return datapoint_path(self.serial, self.lock_channel, 0, output=True)

    @property
    def call_path(self) -> str | None:
        """Output datapoint that reports an incoming call."""
        if self.call_channel is None:
            return None
        return datapoint_path(self.serial, self.call_channel, 0, output=True)


def is_smartap_entry(data: Mapping[str, object]) -> bool:
    """Return whether a config entry uses the Smart AP local API profile."""
    return data.get("gateway_profile") == SMARTAP_PROFILE


def sip_credentials(
    data: Mapping[str, object], options: Mapping[str, object]
) -> tuple[str, str] | None:
    """Return the SIP account and password, or None when SIP is off.

    The options win over the setup data, also when they clear the account.
    """
    merged = {**data, **options}
    username = str(merged.get("smartap_sip_username") or "").strip()
    if not username:
        return None
    return username, str(merged.get("smartap_sip_password") or "")


def sip_server(
    data: Mapping[str, object], options: Mapping[str, object]
) -> tuple[str, int]:
    """Return the SIP server's address and port; the Smart AP's own by default."""
    merged = {**data, **options}
    host = str(merged.get("smartap_sip_host") or "").strip()
    return (
        host or str(merged["gateway_ip"]),
        int(merged.get("smartap_sip_port") or SMARTAP_SIP_PORT),
    )


def sip_ring_station(stations: list["OutdoorStation"]) -> "OutdoorStation | None":
    """Return the station a SIP ring belongs to, if that is unambiguous.

    The Smart AP forwards the call from the indoor station, so the INVITE
    names the indoor station, not the outdoor station that was pressed.
    """
    return stations[0] if len(stations) == 1 else None


def topic_base(username: str) -> str:
    """Return the topic prefix for an API user."""
    return f"wipapi/{username}/"


def datapoint_path(serial: str, channel: int, datapoint: int, *, output: bool) -> str:
    """Build ``<serial>/chXXXX/idpXXXX`` or ``.../odpXXXX``."""
    kind = "odp" if output else "idp"
    return f"{serial}/ch{channel:04d}/{kind}{datapoint:04d}"


def set_datapoint_payload(path: str, value: object, *, second_lock: bool = False) -> str:
    """Return the JSON body for ``datapoint/set``."""
    attributes: dict[str, object] = {"value": value}
    if second_lock:
        attributes["is_secondlock"] = 1
    return json.dumps({"attributes": attributes, "path": path}, separators=(",", ":"))


def _function_id(channel: Mapping[str, Any]) -> int | None:
    # V6.68 sends some function IDs as numbers and others as strings.
    try:
        return int(channel.get("functionId"))
    except (TypeError, ValueError):
        return None


def _first_output_value(channel: Mapping[str, Any]) -> object:
    outputs = channel.get("outputs")
    if not isinstance(outputs, list):
        return None
    for output in outputs:
        if isinstance(output, Mapping) and output.get("i", 0) == 0:
            return output.get("value")
    return None


def _as_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        try:
            return int(value.strip()) != 0
        except ValueError:
            return None
    return None


def smartap_serial(config: Mapping[str, Any]) -> str:
    """Return the Smart Access Point's serial number from a configuration response."""
    data = config.get("data")
    if not isinstance(data, Mapping):
        return ""
    project = data.get("project")
    if isinstance(project, Mapping) and project.get("wipapSerialNumber"):
        return str(project["wipapSerialNumber"])
    devices = data.get("devices")
    if isinstance(devices, list):
        for device in devices:
            if isinstance(device, Mapping) and device.get("serialNumber"):
                return str(device["serialNumber"])
    return ""


def smartap_firmware(config: Mapping[str, Any]) -> str:
    """Return the firmware version string, for example ``V6.68``."""
    data = config.get("data")
    desap = data.get("desap") if isinstance(data, Mapping) else None
    if isinstance(desap, Mapping):
        return str(desap.get("version") or "")
    return ""


def outdoor_stations(config: Mapping[str, Any]) -> list[OutdoorStation]:
    """Return the outdoor stations assigned to the API user.

    A device counts as an outdoor station when it has a door opener channel or
    an incoming call channel. The device list of V6.68 carries no device type.
    """
    data = config.get("data")
    devicelist = data.get("devicelist") if isinstance(data, Mapping) else None
    if not isinstance(devicelist, list):
        return []
    stations: list[OutdoorStation] = []
    for device in devicelist:
        if not isinstance(device, Mapping):
            continue
        serial = str(device.get("serialNumber") or "")
        channels = device.get("channels")
        if not serial or not isinstance(channels, list):
            continue
        lock_channel: int | None = None
        call_channel: int | None = None
        lock_state: bool | None = None
        for channel in channels:
            if not isinstance(channel, Mapping):
                continue
            function = _function_id(channel)
            try:
                index = int(channel.get("i"))
            except (TypeError, ValueError):
                continue
            if function == FUNCTION_DOOR_OPENER and lock_channel is None:
                lock_channel = index
                lock_state = _as_bool(_first_output_value(channel))
            elif function == FUNCTION_INCOMING_CALL and call_channel is None:
                call_channel = index
        if lock_channel is None and call_channel is None:
            continue
        name = str(device.get("displayName") or "").strip()
        if not name:
            short = str(device.get("shortSerialNumber") or serial[-4:])
            name = f"Outdoor station {short}"
        stations.append(
            OutdoorStation(serial, name, lock_channel, call_channel, lock_state)
        )
    return stations


def notification_updates(payload: Mapping[str, Any]) -> list[tuple[str, object]]:
    """Return ``(path, value)`` pairs from a ``notification`` message.

    Other notifications, such as message counters, have no ``devices`` list
    with paths and give an empty result.
    """
    devices = payload.get("devices")
    if not isinstance(devices, list):
        return []
    updates: list[tuple[str, object]] = []
    for device in devices:
        if not isinstance(device, Mapping):
            continue
        path = device.get("path")
        attributes = device.get("attributes")
        if isinstance(path, str) and isinstance(attributes, Mapping):
            updates.append((path, attributes.get("value")))
    return updates


def lock_released(value: object) -> bool | None:
    """Interpret a door opener output: 1 while the lock is released."""
    return _as_bool(value)


def call_details(value: object) -> dict[str, object] | None:
    """Return the call details when a call datapoint reports a ring.

    V6.68 reports a ring as ``{"status":0,"block":1,"floor":1,"room":1}``; the
    arrival of that object is the ring itself.
    """
    if isinstance(value, Mapping):
        return dict(value)
    return None


def _decode(payload: bytes) -> dict[str, Any] | None:
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return decoded if isinstance(decoded, dict) else None


def _new_mqtt_client(username: str, password: str) -> Any:
    import paho.mqtt.client as mqtt

    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"ha-abb-welcome-{int(time.time() * 1000) % 10**9}",
        protocol=mqtt.MQTTv311,
    )
    client.username_pw_set(username, password)
    return client


def _is_auth_failure(reason_code: Any) -> bool:
    value = getattr(reason_code, "value", reason_code)
    # MQTT 3.1.1 CONNACK 4/5 and their MQTT 5 equivalents 134/135.
    return value in (4, 5, 134, 135)


def fetch_configuration(
    host: str,
    port: int,
    username: str,
    password: str,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Connect once, read the configuration and disconnect. Blocking."""
    base = topic_base(username)
    done = threading.Event()
    result: dict[str, Any] = {}

    client = _new_mqtt_client(username, password)

    def on_connect(cl, _userdata, _flags, reason_code, _props=None) -> None:
        if getattr(reason_code, "is_failure", False):
            result["error"] = (
                SmartApAuthError("rejected")
                if _is_auth_failure(reason_code)
                else SmartApError(f"connect refused: {reason_code}")
            )
            done.set()
            return
        cl.subscribe(base + "configuration/response", qos=1)

    def on_subscribe(cl, _userdata, _mid, _codes, _props=None) -> None:
        cl.publish(base + "configuration/query", "", qos=1)

    def on_message(_cl, _userdata, message) -> None:
        decoded = _decode(message.payload)
        if decoded is not None:
            result["config"] = decoded
            done.set()

    client.on_connect = on_connect
    client.on_subscribe = on_subscribe
    client.on_message = on_message
    try:
        client.connect(host, port, keepalive=30)
    except (OSError, ValueError) as err:
        # paho raises ValueError for an empty host or a port out of range.
        raise SmartApError(f"cannot connect: {err}") from err
    client.loop_start()
    try:
        done.wait(timeout)
    finally:
        client.disconnect()
        client.loop_stop()
    if "error" in result:
        raise result["error"]
    if "config" not in result:
        raise SmartApError("no configuration response")
    return result["config"]


class SmartApClient:
    """Persistent connection to the local API.

    paho runs its own thread; every callback given here is called from that
    thread. The Home Assistant side moves them onto the event loop.
    """

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        *,
        on_config: Callable[[dict[str, Any]], None],
        on_updates: Callable[[list[tuple[str, object]]], None],
        on_connection: Callable[[bool], None],
        on_refused: Callable[[bool], None] | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._base = topic_base(username)
        self._on_config = on_config
        self._on_updates = on_updates
        self._on_connection = on_connection
        # Called with True when the Smart AP rejected the user or password.
        self._on_refused = on_refused
        self._connected = False
        self._stopping = False
        self._client = _new_mqtt_client(username, password)
        self._client.reconnect_delay_set(min_delay=2, max_delay=60)
        self._client.on_connect = self._handle_connect
        self._client.on_disconnect = self._handle_disconnect
        self._client.on_subscribe = self._handle_subscribe
        self._client.on_message = self._handle_message

    @property
    def connected(self) -> bool:
        return self._connected

    def start(self) -> None:
        """Connect in the background; paho reconnects on its own."""
        self._client.connect_async(self._host, self._port, keepalive=30)
        self._client.loop_start()

    def stop(self) -> None:
        self._stopping = True
        self._client.disconnect()
        self._client.loop_stop()

    def heartbeat(self) -> None:
        if self._connected:
            self._client.publish(self._base + "heartbeat", "", qos=0)

    def request_configuration(self) -> None:
        if self._connected:
            self._client.publish(self._base + "configuration/query", "", qos=1)

    def set_datapoint(self, path: str, value: object, *, second_lock: bool = False) -> bool:
        """Send one write. True = handed to the broker, not confirmed by the lock."""
        if not self._connected:
            return False
        info = self._client.publish(
            self._base + "datapoint/set",
            set_datapoint_payload(path, value, second_lock=second_lock),
            qos=1,
        )
        return info.rc == 0

    def _handle_connect(self, client, _userdata, _flags, reason_code, _props=None) -> None:
        if getattr(reason_code, "is_failure", False):
            _LOGGER.warning("[abb] Smart AP refused the API login: %s", reason_code)
            if self._on_refused is not None:
                self._on_refused(_is_auth_failure(reason_code))
            return
        client.subscribe(
            [
                (self._base + "configuration/response", 1),
                (self._base + "notification", 1),
            ]
        )

    def _handle_subscribe(self, _client, _userdata, _mid, _codes, _props=None) -> None:
        self._connected = True
        self._on_connection(True)
        # The heartbeat starts notifications; the query refreshes every state
        # that changed while the connection was down.
        self.heartbeat()
        self.request_configuration()

    def _handle_disconnect(self, _client, _userdata, _flags, reason_code, _props=None) -> None:
        was_connected = self._connected
        self._connected = False
        if was_connected:
            if not self._stopping:
                _LOGGER.warning("[abb] Smart AP local API disconnected: %s", reason_code)
            self._on_connection(False)

    def _handle_message(self, _client, _userdata, message) -> None:
        decoded = _decode(message.payload)
        if decoded is None:
            return
        if message.topic.endswith("/configuration/response"):
            self._on_config(decoded)
        elif message.topic.endswith("/notification"):
            updates = notification_updates(decoded)
            if updates:
                self._on_updates(updates)
