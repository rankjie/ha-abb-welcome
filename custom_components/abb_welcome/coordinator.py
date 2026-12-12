"""DataUpdateCoordinator that polls the ABB portal for intercom events."""

from __future__ import annotations

import asyncio
import base64
import http.client
import json
import socket
import ssl
import tempfile
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
import urllib3
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .const import DEFAULT_PORTAL_URL, DOMAIN
from .redaction import get_redacting_logger
from .text import repair_utf8_mojibake

_LOGGER = get_redacting_logger(__name__)
_LOG = "[abb] "

HISTORY_TYPES = ",".join(
    [
        # Root of HA/app-initiated live views; its payload names the station
        # and the view's screenshot links to it through belongsTo.
        "com.abb.ispf.event.welcome.call-surveillance",
        "com.abb.ispf.event.welcome.ring",
        "com.abb.ispf.event.welcome.call-answered",
        "com.abb.ispf.event.welcome.call-terminated",
        "com.abb.ispf.event.welcome.call-missed",
        "com.abb.ispf.event.welcome.door-open",
        "com.abb.ispf.event.welcome.screenshot",
        "com.abb.ispf.event.welcome.light",
    ]
)
_HISTORY_EVENT_TYPES = frozenset(HISTORY_TYPES.split(","))
_CALL_OUTCOMES = ("call-answered", "call-missed", "call-terminated")

POLL_INTERVAL_SECONDS = 30
HISTORY_PAGE_SIZE = 20
HISTORY_EVENT_CAP = 200
SCREENSHOT_HISTORY_TYPE = "com.abb.ispf.event.welcome.screenshot"
RING_HISTORY_TYPE = "com.abb.ispf.event.welcome.ring"
CALL_OUTCOME_HISTORY_TYPES = ",".join(
    f"com.abb.ispf.event.welcome.{kind}"
    for kind in _CALL_OUTCOMES
)
CALL_HISTORY_CACHE_SECONDS = 15
# Photos are requested lazily for rows the card may have loaded minutes ago,
# so a photo request reuses a read this old instead of re-reading the portal.
CALL_HISTORY_PHOTO_CACHE_SECONDS = 5 * 60
CALL_HISTORY_READ_SECONDS = 10
CALL_HISTORY_MAX_PAGE_BYTES = 8 * 1024 * 1024
RING_EVENT_POLL_DELAYS = (2.0, 5.0, 10.0, 20.0)
STATION_SCREENSHOT_STORAGE_VERSION = 1
STATION_SCREENSHOT_SAVE_DELAY_SECONDS = 1.0


def station_screenshot_storage_key(entry_id: str) -> str:
    """Return the storage key holding one entry's per-station screenshots."""
    return f"{DOMAIN}.{entry_id}.station_screenshots"


@dataclass
class IntercomEvent:
    """A single intercom event from the portal."""

    event_id: str
    event_type: str  # ring, screenshot, door-open, call-terminated, etc.
    timestamp: str
    sender: str
    belongs_to: str = ""
    image_data: bytes | None = None
    payload_text: str = ""
    station_id: str = ""
    local_id: str = ""
    local_name: str = ""


class CallHistoryEvents(tuple):
    """Events with the completeness of the optional photo enrichment."""

    def __new__(cls, events=(), *, photos_incomplete=False):
        result = super().__new__(cls, events)
        result.photos_incomplete = photos_incomplete
        return result


@dataclass
class ABBWelcomeData:
    """Coordinator data: latest events + latest screenshot."""

    events: list[IntercomEvent] = field(default_factory=list)
    latest_screenshot_event: IntercomEvent | None = None
    latest_screenshots_by_station: dict[str, IntercomEvent] = field(
        default_factory=dict
    )
    last_event: IntercomEvent | None = None
    history_loaded: bool = False

    @property
    def latest_screenshot(self) -> bytes | None:
        return self.latest_screenshot_event.image_data if self.latest_screenshot_event else None

    @property
    def latest_screenshot_event_id(self) -> str:
        return self.latest_screenshot_event.event_id if self.latest_screenshot_event else ""


class ABBWelcomeCoordinator(DataUpdateCoordinator[ABBWelcomeData]):
    """Poll the ABB portal for intercom events."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry.entry_id}_events",
            update_interval=None,  # we drive polling manually
        )
        self._cert_pem: bytes = entry.data.get("certificate_pem", "").encode()
        self._key_pem: bytes = entry.data.get("private_key_pem", "").encode()
        self._ring_poll_task: asyncio.Task[None] | None = None
        self._call_history_lock = asyncio.Lock()
        # include_photos -> (monotonic read time, events)
        self._call_history_cache: dict[bool, tuple[float, tuple[IntercomEvent, ...]]] = {}
        self._screenshot_history_checked = False
        self._portal_url = str(
            entry.data.get("portal_url", DEFAULT_PORTAL_URL) or DEFAULT_PORTAL_URL
        ).rstrip("/")
        self._data = ABBWelcomeData()
        self._screenshot_store: Store[dict[str, Any]] = Store(
            hass,
            STATION_SCREENSHOT_STORAGE_VERSION,
            station_screenshot_storage_key(entry.entry_id),
            private=True,
        )
        self._has_certs = bool(self._cert_pem and self._key_pem)
        self._station_names = {
            str(door.get("station_id", "")).strip(): str(
                door.get("name") or door.get("station_id") or ""
            )
            for door in entry.data.get("doors", []) or []
            if str(door.get("station_id", "")).strip()
        }

    @staticmethod
    def _timestamp_seconds(value: str | int | float | None) -> float | None:
        if value in (None, ""):
            return None
        if isinstance(value, (int, float)):
            return float(value)
        text = str(value).strip()
        if not text:
            return None
        if text.isdigit():
            return float(text)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()

    @classmethod
    def _event_order(cls, event: IntercomEvent) -> tuple[bool, float]:
        stamp = cls._timestamp_seconds(event.timestamp)
        return stamp is not None, stamp or 0

    def _station_event_for_screenshot(
        self,
        screenshot: IntercomEvent,
        events: dict[str, IntercomEvent],
    ) -> IntercomEvent | None:
        """Respect explicit portal links, including station-less call outcomes."""
        if screenshot.belongs_to:
            candidates = []
            seen = {screenshot.event_id}
            parent_id = screenshot.belongs_to
            while parent_id:
                if parent_id in seen:
                    return None
                seen.add(parent_id)
                parent = events.get(parent_id)
                if parent is None:
                    # The root can fall outside the page. Only outcomes
                    # reference a call here. A ring may itself name a gateway.
                    candidates.extend(
                        event for event in events.values()
                        if event.station_id and event.event_type in _CALL_OUTCOMES
                        and event.belongs_to == parent_id
                    )
                    break
                if parent.station_id:
                    candidates.append(parent)
                if parent.event_type in ("ring", "call-surveillance"):
                    break
                if parent.event_type not in _CALL_OUTCOMES:
                    return None
                parent_id = parent.belongs_to
        else:
            # Some older events have no parent link. Only a single nearby
            # station is usable: two calls can ring seconds apart.
            stamp = self._timestamp_seconds(screenshot.timestamp)
            if stamp is None:
                return None
            candidates = [
                event for event in events.values()
                if event.station_id and event.event_type in ("ring", "call-surveillance")
                and (other := self._timestamp_seconds(event.timestamp)) is not None
                and abs(stamp - other) <= 120
            ]
            if not any(self._event_order(event)[1] <= stamp for event in candidates):
                return None
        if len({event.station_id for event in candidates}) != 1:
            return None
        return candidates[0]

    @property
    def has_certs(self) -> bool:
        return self._has_certs

    def _screenshot_id(self, station_id: str) -> str:
        if not station_id:
            return self._data.latest_screenshot_event_id
        event = self._data.latest_screenshots_by_station.get(station_id)
        return event.event_id if event else ""

    def async_schedule_ring_poll(self, station_id: str = "") -> None:
        """Start one bounded portal-poll sequence for the latest SIP ring."""
        if not self._has_certs:
            return
        if self._ring_poll_task is not None and not self._ring_poll_task.done():
            self._ring_poll_task.cancel()
        previous_id = self._screenshot_id(station_id)
        self._ring_poll_task = self.hass.async_create_background_task(
            self._async_poll_for_new_screenshot(station_id, previous_id),
            name="abb_welcome_ring_event_poll",
        )

    async def _async_poll_for_new_screenshot(self, station_id: str, previous_id: str) -> None:
        """Refresh briefly after a ring, stopping once its screenshot arrives."""
        current_task = asyncio.current_task()
        elapsed = 0.0
        try:
            for delay in RING_EVENT_POLL_DELAYS:
                await asyncio.sleep(max(0.0, delay - elapsed))
                elapsed = delay
                if self._screenshot_id(station_id) != previous_id:
                    return
                await self.async_request_refresh()
                if self._screenshot_id(station_id) != previous_id:
                    _LOGGER.info(
                        _LOG + "Ring-triggered poll found a new screenshot after %.0fs",
                        elapsed,
                    )
                    return
        finally:
            if self._ring_poll_task is current_task:
                self._ring_poll_task = None

    async def async_stop_ring_poll(self) -> None:
        """Cancel the ring-triggered portal poll during config-entry unload."""
        task = self._ring_poll_task
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        if self._ring_poll_task is task:
            self._ring_poll_task = None

    def _make_session(self) -> tuple[requests.Session, list[str]]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        ct = tempfile.NamedTemporaryFile(suffix=".pem", delete=False)
        ct.write(self._cert_pem)
        ct.close()
        kt = tempfile.NamedTemporaryFile(suffix=".pem", delete=False)
        kt.write(self._key_pem)
        kt.close()
        s = requests.Session()
        s.cert = (ct.name, kt.name)
        return s, [ct.name, kt.name]

    def _cleanup(self, paths: list[str]) -> None:
        for p in paths:
            try:
                Path(p).unlink(missing_ok=True)
            except OSError:
                pass

    @staticmethod
    def _raw_event_has_screenshot(event: dict[str, Any]) -> bool:
        """Return whether an event contains a JPEG-like screenshot payload."""
        if (event.get("type") or "").rsplit(".", 1)[-1] != "screenshot":
            return False
        payload_b64 = event.get("payload", "")
        if not isinstance(payload_b64, str) or not payload_b64:
            return False
        try:
            pad = "=" * (-len(payload_b64) % 4)
            return base64.b64decode(payload_b64 + pad)[:2] == b"\xff\xd8"
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _valid_event(item: Any, allowed_types: set[str] | frozenset[str]) -> bool:
        return (
            isinstance(item, dict)
            and isinstance(item.get("id"), str)
            and 0 < len(item["id"]) <= 256
            and isinstance(item.get("type"), str)
            and item["type"] in allowed_types
            and isinstance(item.get("belongsTo"), (str, type(None)))
        )

    @classmethod
    def _response_events(cls, response: requests.Response) -> list[dict[str, Any]]:
        """Validate history before treating a page as the event baseline."""
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise TypeError("Unexpected portal event response")
        events = data.get("events")
        if not isinstance(events, list):
            raise TypeError("Unexpected portal events value")
        valid = [event for event in events if cls._valid_event(event, _HISTORY_EVENT_TYPES)]
        if events and not valid:
            raise TypeError("No valid portal history events")
        if len(valid) != len(events):
            _LOGGER.warning(_LOG + "Ignored %d invalid history events", len(events) - len(valid))
        return valid

    @staticmethod
    def _nested_exceptions(error: BaseException) -> tuple[BaseException, ...]:
        """Return a bounded exception chain without reading message text."""
        found: list[BaseException] = []
        pending = [error]
        seen: set[int] = set()
        while pending and len(found) < 12:
            current = pending.pop(0)
            if id(current) in seen:
                continue
            seen.add(id(current))
            found.append(current)
            nested = (
                current.__cause__,
                current.__context__,
                getattr(current, "reason", None),
                *current.args,
            )
            pending.extend(
                item for item in nested if isinstance(item, BaseException)
            )
        return tuple(found)

    @classmethod
    def _connection_failure_kind(cls, error: BaseException) -> str:
        """Classify a connection failure using exception types only."""
        chain = cls._nested_exceptions(error)
        if any(
            isinstance(
                item,
                (
                    requests.exceptions.SSLError,
                    urllib3.exceptions.SSLError,
                    ssl.CertificateError,
                    ssl.SSLError,
                ),
            )
            for item in chain
        ):
            return "tls"
        if any(
            isinstance(item, socket.gaierror)
            or (
                type(item).__module__.startswith("urllib3")
                and type(item).__name__ == "NameResolutionError"
            )
            for item in chain
        ):
            return "dns"
        if any(isinstance(item, http.client.RemoteDisconnected) for item in chain):
            return "remote-close"
        if any(isinstance(item, ConnectionResetError) for item in chain):
            return "reset"
        if any(isinstance(item, ConnectionRefusedError) for item in chain):
            return "refused"
        if any(isinstance(item, BrokenPipeError) for item in chain):
            return "broken-pipe"
        if any(
            isinstance(
                item,
                (
                    TimeoutError,
                    urllib3.exceptions.ConnectTimeoutError,
                    urllib3.exceptions.ReadTimeoutError,
                ),
            )
            for item in chain
        ):
            return "timeout"
        if any(
            isinstance(item, urllib3.exceptions.NewConnectionError)
            for item in chain
        ):
            return "new-connection"
        if any(isinstance(item, urllib3.exceptions.ProtocolError) for item in chain):
            return "protocol"
        if any(isinstance(item, urllib3.exceptions.MaxRetryError) for item in chain):
            return "max-retries"
        return "connection"

    @classmethod
    def _request_failure_details(
        cls,
        error: requests.RequestException,
    ) -> tuple[str, int | str]:
        """Return diagnostics that cannot expose portal response content."""
        if isinstance(error, requests.exceptions.SSLError):
            kind = "tls"
        elif isinstance(error, requests.exceptions.ProxyError):
            kind = "proxy"
        elif isinstance(error, requests.exceptions.ConnectTimeout):
            kind = "connect-timeout"
        elif isinstance(error, requests.exceptions.ReadTimeout):
            kind = "read-timeout"
        elif isinstance(error, requests.Timeout):
            kind = "timeout"
        elif isinstance(error, requests.ConnectionError):
            kind = cls._connection_failure_kind(error)
        elif isinstance(error, requests.HTTPError):
            kind = "http"
        else:
            kind = "request"

        response = getattr(error, "response", None)
        status = getattr(response, "status_code", None)
        return kind, status if isinstance(status, int) else "none"

    def _fetch_latest_historical_screenshot(
        self,
        session: requests.Session,
    ) -> list[dict[str, Any]]:
        """Fetch the newest screenshot without scanning mixed history pages."""
        response = session.get(
            f"{self._portal_url}/event",
            params={
                "type": SCREENSHOT_HISTORY_TYPE,
                "order": "desc",
                "pagination_limit": 1,
                "pagination_page": 1,
            },
            timeout=15,
        )
        events = self._response_events(response)
        return [event for event in events if self._raw_event_has_screenshot(event)][:1]

    def _decode_event(self, evt: dict[str, Any]) -> IntercomEvent:
        """Decode one ABB event without guessing its call or station."""
        event = IntercomEvent(
            event_id=evt.get("id", ""),
            event_type=(evt.get("type") or "").rsplit(".", 1)[-1],
            timestamp=evt.get("timestamp", ""),
            sender=evt.get("sender", ""),
            belongs_to=evt.get("belongsTo") or "",
        )
        payload_b64 = evt.get("payload", "")
        if isinstance(payload_b64, str) and payload_b64:
            try:
                raw = base64.b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
                if raw.startswith(b"\xff\xd8"):
                    event.image_data = raw
                else:
                    text = raw.decode("utf-8", "replace")
                    event.payload_text = text[:500]
                    payload = json.loads(text)
                    if isinstance(payload, dict):
                        event.local_id = str(payload.get("local_id") or "").strip()
                        event.local_name = repair_utf8_mojibake(
                            str(payload.get("local_name") or "").strip()
                        )
                        if event.local_id:
                            event.station_id = event.local_id.split("@", 1)[
                                0
                            ].removeprefix("sip:")
            except (TypeError, ValueError):
                pass
        if event.station_id and not event.local_name:
            event.local_name = self._station_names.get(event.station_id, "")
        return event

    def _read_call_history_page(
        self,
        session: requests.Session,
        types: str,
        page: int,
        limit: int,
        deadline: float,
    ) -> list[IntercomEvent]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise requests.Timeout("ABB call history read budget expired")
        with session.get(
            f"{self._portal_url}/event",
            params={
                "type": types,
                "order": "desc",
                "pagination_limit": limit,
                "pagination_page": page,
            },
            stream=True,
            allow_redirects=False,
            timeout=min(4, remaining),
        ) as response:
            response.raise_for_status()
            raw = bytearray()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if time.monotonic() >= deadline:
                    raise requests.Timeout("ABB call history read budget expired")
                if len(raw) + len(chunk) > CALL_HISTORY_MAX_PAGE_BYTES:
                    raise ValueError("ABB call history page exceeds size limit")
                raw.extend(chunk)
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise TypeError("Invalid ABB call history response")
        items = payload.get("events")
        if items is None:
            return []
        if not isinstance(items, list):
            raise TypeError("Invalid ABB call history event list")
        allowed_types = set(types.split(","))
        return [
            self._decode_event(item)
            for item in items[:limit]
            if self._valid_event(item, allowed_types)
        ]

    def _fetch_portal_call_history(
        self, include_photos: bool
    ) -> tuple[IntercomEvent, ...]:
        """Read recent rings and bounded pages of related events independently."""
        deadline = time.monotonic() + CALL_HISTORY_READ_SECONDS
        session, tmp_paths = self._make_session()
        try:
            rings = self._read_call_history_page(
                session, RING_HISTORY_TYPE, 1, 20, deadline
            )
            if not rings:
                return ()
            events = list(rings)
            ring_times = [self._timestamp_seconds(ring.timestamp) for ring in rings]
            oldest_ring = min(
                (stamp for stamp in ring_times if stamp is not None), default=None
            )
            groups = [(CALL_OUTCOME_HISTORY_TYPES, 20, 4)]
            if include_photos:
                groups.append((SCREENSHOT_HISTORY_TYPE, 10, 3))
            photos_incomplete = False
            for types, limit, max_pages in groups:
                # Each bounded enrichment gets its own budget. A slow outcome
                # lookup must not consume the photo lookup's entire budget.
                deadline = time.monotonic() + CALL_HISTORY_READ_SECONDS
                for page in range(1, max_pages + 1):
                    try:
                        related = self._read_call_history_page(
                            session, types, page, limit, deadline
                        )
                    except (requests.RequestException, ValueError, TypeError):
                        # Unavailable enrichment must not hide verified rings.
                        if types == SCREENSHOT_HISTORY_TYPE:
                            photos_incomplete = True
                        break
                    events.extend(related)
                    oldest_related = (
                        self._timestamp_seconds(related[-1].timestamp)
                        if related
                        else None
                    )
                    if len(related) < limit or (
                        oldest_ring is not None
                        and oldest_related is not None
                        and oldest_related < oldest_ring
                    ):
                        break
            return CallHistoryEvents(events, photos_incomplete=photos_incomplete)
        finally:
            session.close()
            self._cleanup(tmp_paths)

    async def async_fetch_call_history(
        self, include_photos: bool, *, allow_partial: bool = False,
        force_refresh: bool = False,
    ) -> tuple[IntercomEvent, ...]:
        """Coalesce reads during a short, in-memory cache window; no archive."""
        max_age = (
            CALL_HISTORY_PHOTO_CACHE_SECONDS if allow_partial else CALL_HISTORY_CACHE_SECONDS
        )
        async with self._call_history_lock:
            cached = self._call_history_cache.get(include_photos)
            if (not force_refresh and cached is not None
                and time.monotonic() - cached[0] < max_age
                and (allow_partial or not getattr(cached[1], "photos_incomplete", False))):
                return cached[1]
            events = await self.hass.async_add_executor_job(
                self._fetch_portal_call_history, include_photos
            )
            read_at = time.monotonic()
            self._call_history_cache[include_photos] = (read_at, events)
            asyncio.get_running_loop().call_later(
                CALL_HISTORY_PHOTO_CACHE_SECONDS,
                self._expire_call_history,
                include_photos,
                read_at,
            )
            return events

    def _expire_call_history(self, include_photos: bool, read_at: float) -> None:
        cached = self._call_history_cache.get(include_photos)
        if cached is not None and cached[0] == read_at:
            self._call_history_cache.pop(include_photos, None)

    @staticmethod
    def _deduplicate_events(events: list[IntercomEvent]) -> list[IntercomEvent]:
        """Keep newest-first events while removing duplicate portal IDs."""
        unique: list[IntercomEvent] = []
        seen_ids: set[str] = set()
        for event in events:
            if event.event_id:
                if event.event_id in seen_ids:
                    continue
                seen_ids.add(event.event_id)
            unique.append(event)
        return unique

    def poll_events(self) -> ABBWelcomeData:
        """Synchronous poll — called via async_add_executor_job."""
        if not self._has_certs:
            return self._data

        session, tmps = self._make_session()
        try:
            params: dict[str, Any] = {
                "type": HISTORY_TYPES,
                "order": "desc",
                "pagination_limit": HISTORY_PAGE_SIZE,
                "pagination_page": 1,
            }

            response = session.get(
                f"{self._portal_url}/event", params=params, timeout=15
            )
            try:
                normal_events = self._response_events(response)
            except TypeError:
                _LOGGER.warning(_LOG + "Portal history poll failed (kind=invalid_response)")
                return self._data
            raw_events = list(normal_events)

            if not self._screenshot_history_checked:
                if any(
                    self._raw_event_has_screenshot(event) for event in normal_events
                ):
                    self._screenshot_history_checked = True
                else:
                    try:
                        historical = self._fetch_latest_historical_screenshot(session)
                    except (requests.RequestException, ValueError, TypeError):
                        # Do not include response details here: portal errors can
                        # contain private identifiers or payload fragments.
                        _LOGGER.warning(
                            _LOG + "Initial screenshot history lookup failed"
                        )
                    else:
                        self._screenshot_history_checked = True
                        raw_events.extend(historical)

            if not raw_events:
                self._data = replace(self._data, history_loaded=True)
                return self._data

            polled_events = [self._decode_event(evt) for evt in raw_events]
            merged = self._deduplicate_events(polled_events + self._data.events)
            merged.sort(key=self._event_order, reverse=True)
            calls = {
                event.event_id: event for event in merged
                if event.event_id and event.event_type != "screenshot"
            }
            data = replace(
                self._data,
                history_loaded=True,
                latest_screenshots_by_station=dict(self._data.latest_screenshots_by_station),
            )

            # Revisit unresolved pictures when their parent arrives on a later
            # page. Keep the latest records even after they leave the history cap.
            for index in reversed(range(len(merged))):
                event = merged[index]
                if event.event_type != "screenshot":
                    if not data.last_event or self._event_order(event) >= self._event_order(data.last_event):
                        data.last_event = event
                    continue
                if not event.image_data:
                    continue
                if not event.station_id:
                    station = self._station_event_for_screenshot(event, calls)
                    if station:
                        event = merged[index] = replace(
                            event,
                            station_id=station.station_id,
                            local_id=station.local_id,
                            local_name=station.local_name,
                        )
                latest = data.latest_screenshot_event
                if not latest or self._event_order(event) >= self._event_order(latest):
                    data.latest_screenshot_event = event
                if event.station_id:
                    current = data.latest_screenshots_by_station.get(event.station_id)
                    if not current or self._event_order(event) >= self._event_order(current):
                        data.latest_screenshots_by_station[event.station_id] = event

            data.events = merged[:HISTORY_EVENT_CAP]
            self._data = data
            _LOGGER.info(
                _LOG + "Polled %d events (%d screenshots)",
                len(polled_events),
                sum(1 for event in polled_events if event.image_data),
            )
            return self._data

        except requests.RequestException as err:
            kind, status = self._request_failure_details(err)
            _LOGGER.warning(
                _LOG + "Portal history poll failed (kind=%s, status=%s)",
                kind,
                status,
            )
            return self._data
        finally:
            session.close()
            self._cleanup(tmps)

    def _station_screenshot_ids(self) -> dict[str, str]:
        return {
            station_id: event.event_id
            for station_id, event in self._data.latest_screenshots_by_station.items()
        }

    def _station_screenshots_payload(self) -> dict[str, Any]:
        by_station = self._data.latest_screenshots_by_station
        return {
            "stations": {
                station_id: {
                    "event_id": event.event_id,
                    "timestamp": event.timestamp,
                    "local_name": event.local_name,
                    "image": base64.b64encode(event.image_data or b"").decode(),
                }
                for station_id, event in by_station.items()
                if event.image_data
            }
        }

    async def async_restore_station_screenshots(self) -> None:
        """Load per-station screenshots kept across Home Assistant restarts.

        The portal's first page only covers the most recent events, so a
        station that has been quiet would otherwise lose its picture.
        """
        stored = await self._screenshot_store.async_load()
        if stored is None:
            return
        stations = stored.get("stations") if isinstance(stored, dict) else None
        if not isinstance(stations, dict):
            _LOGGER.warning(_LOG + "Ignoring malformed station screenshot cache")
            return
        restored = 0
        for station_id, raw in stations.items():
            try:
                event = IntercomEvent(
                    event_id=str(raw["event_id"]),
                    event_type="screenshot",
                    timestamp=str(raw["timestamp"]),
                    sender="",
                    image_data=base64.b64decode(raw["image"], validate=True),
                    station_id=str(station_id),
                    local_name=str(raw.get("local_name") or ""),
                )
            except (KeyError, TypeError, ValueError):
                _LOGGER.warning(_LOG + "Ignoring malformed cached station screenshot")
                continue
            if event.image_data[:2] != b"\xff\xd8":
                _LOGGER.warning(
                    _LOG + "Ignoring cached station screenshot without JPEG data"
                )
                continue
            self._data.latest_screenshots_by_station.setdefault(event.station_id, event)
            restored += 1
        _LOGGER.info(_LOG + "Restored %d cached station screenshot(s)", restored)

    async def _async_update_data(self) -> ABBWelcomeData:
        before = self._station_screenshot_ids()
        data = await self.hass.async_add_executor_job(self.poll_events)
        if self._station_screenshot_ids() != before:
            payload = self._station_screenshots_payload()
            self._screenshot_store.async_delay_save(
                lambda: payload,
                STATION_SCREENSHOT_SAVE_DELAY_SECONDS,
            )
        return data
