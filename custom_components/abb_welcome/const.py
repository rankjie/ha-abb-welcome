"""Constants and gateway capabilities for the ABB Welcome integration."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

DOMAIN = "abb_welcome"

CONF_ABB_USERNAME = "abb_username"
CONF_ABB_PASSWORD = "abb_password"
CONF_GATEWAY_IP = "gateway_ip"
CONF_GATEWAY_UUID_OVERRIDE = "gateway_uuid_override"
CONF_GATEWAY_PASSWORD = "gateway_password"  # config-flow field name
CONF_GATEWAY_PROFILE = "gateway_profile"

GATEWAY_PROFILE_WEB_ADMIN = "web_admin"
GATEWAY_PROFILE_APP_MANAGED = "app_managed"
GATEWAY_PROFILE_SMARTAP_LOCAL = "smartap_local"
GATEWAY_PROFILES = (
    GATEWAY_PROFILE_WEB_ADMIN,
    GATEWAY_PROFILE_APP_MANAGED,
    GATEWAY_PROFILE_SMARTAP_LOCAL,
)

# Smart Access Point local API (MQTT); the address is CONF_GATEWAY_IP.
CONF_SMARTAP_PORT = "smartap_port"
CONF_SMARTAP_USERNAME = "smartap_username"
CONF_SMARTAP_PASSWORD = "smartap_password"
# Optional SIP account for real-time rings, on the Smart AP's SIP server unless
# another one (a PBX the indoor station forwards to) is set.
CONF_SMARTAP_SIP_USERNAME = "smartap_sip_username"
CONF_SMARTAP_SIP_PASSWORD = "smartap_sip_password"
CONF_SMARTAP_SIP_HOST = "smartap_sip_host"
CONF_SMARTAP_SIP_PORT = "smartap_sip_port"

GEO_URL = "https://geo.mybuildings.abb.com"
DEFAULT_PORTAL_URL = "https://api.eu.mybuildings.abb.com"

CLIENT_TYPE = "com.abb.ispf.client.globalip.app.abb.android"
# Discovery entries the official app offers for pairing (IP gateways and
# Wi-Fi indoor stations); the type is compared case-insensitively.
GATEWAY_CLIENT_TYPES = (
    "com.abb.ispf.client.welcome.gateway",
    "com.abb.ispf.client.globalip.gateway",
)
PAIRABLE_CLIENT_TYPES = (*GATEWAY_CLIENT_TYPES, "com.abb.ispf.client.welcome.panel")

EVENT_TYPE_DISCOVERY = "com.abb.ispf.event.discovery"
EVENT_TYPE_CONNECT = "com.abb.ispf.event.welcome.connect"
EVENT_TYPE_ACL_UPDATE = "com.abb.ispf.event.welcome.acl-update"

SIP_PORT = 5060
SIP_PORT_TLS = 5061

DATA_PORTAL_STATE = "portal_state"

EVENT_DISCOVERY_CHANGED = f"{DOMAIN}_discovery_changed"

GO2RTC_RTSP_HOST = "127.0.0.1"
GO2RTC_RTSP_PORT = 18554

CONF_LAN_RTSP_HOST = "lan_rtsp_host"
CONF_LAN_RTSP_PORT = "lan_rtsp_port"
CONF_LAN_RTSP_PROXY = "lan_rtsp_proxy"
DEFAULT_LAN_RTSP_PROXY = True
DEFAULT_LAN_RTSP_BIND_HOST = "0.0.0.0"
DEFAULT_LAN_RTSP_PORT = 18556
DEFAULT_LAN_RTSP_PORT_PICK_ATTEMPTS = 100

CONF_ALLOW_PICKUP = "allow_pickup"
DEFAULT_ALLOW_PICKUP = True
CONF_PREVIEW_BEFORE_ANSWER = "preview_before_answer"
DEFAULT_PREVIEW_BEFORE_ANSWER = False
CONF_CAMERA_STILL_IMAGE = "camera_still_image"
DEFAULT_CAMERA_STILL_IMAGE = True
CONF_RING_LIVE_STILL = "ring_live_still"
DEFAULT_RING_LIVE_STILL = False
# Video size HA accepts when a ringing station offers several. "first" takes
# the first offered line; the sizes are the ones ABB gateways offer.
CONF_RING_VIDEO_SIZE = "ring_video_size"
RING_VIDEO_SIZE_FIRST = "first"
RING_VIDEO_SIZES = (RING_VIDEO_SIZE_FIRST, "352x288", "640x480", "1024x600", "1280x720")
DEFAULT_RING_VIDEO_SIZE = RING_VIDEO_SIZE_FIRST

# Per-integration option: which unlock strategy to use.
#   hybrid   — fast plain MESSAGE for an explicit physical-default station,
#              INVITE-then-MESSAGE for the rest. Legacy web-admin entries use
#              their historical first-stored-door fallback.
#   fast     — always use the plain MESSAGE path. Lowest latency overall, but
#              not all gateways target it; app-managed multi-door use is blocked.
#   standard — always set up an INVITE first (mirrors the official mobile app).
#              Most compatible; ~1-2s extra per unlock.
CONF_UNLOCK_STRATEGY = "unlock_strategy"
CONF_DEFAULT_UNLOCK_STATION_ID = "default_unlock_station_id"
# Door opener codes from the outdoor station's "3rd party door opener
# settings". When set, the lock is opened by an in-call dtmf-relay INFO
# instead of the MRANGE MESSAGE the unlock strategy selects.
CONF_DTMF_UNLOCK_CODE = "dtmf_unlock_code"
CONF_DTMF_SECOND_LOCK_CODE = "dtmf_second_lock_code"
DTMF_CODE_PATTERN = r"[0-9A-Da-d*#]{1,16}"
UNLOCK_STRATEGY_HYBRID = "hybrid"
UNLOCK_STRATEGY_FAST = "fast"
UNLOCK_STRATEGY_STANDARD = "standard"
UNLOCK_STRATEGIES = (
    UNLOCK_STRATEGY_HYBRID,
    UNLOCK_STRATEGY_FAST,
    UNLOCK_STRATEGY_STANDARD,
)
DEFAULT_UNLOCK_STRATEGY = UNLOCK_STRATEGY_HYBRID
APP_MANAGED_TOPOLOGY_REFRESH_ERROR = (
    "Door topology refresh is not supported for app-managed M2240x/ASI22 "
    "devices; re-pair the integration after topology changes"
)
SMARTAP_TOPOLOGY_REFRESH_ERROR = (
    "A Smart Access Point entry reads its outdoor stations when it loads; "
    "reload the entry after assigning stations to the API user"
)
TOPOLOGY_REFRESH_ACTION_REFRESH = "refresh"
TOPOLOGY_REFRESH_ACTION_SKIP = "skip"
TOPOLOGY_REFRESH_ACTION_ERROR = "error"


@dataclass(frozen=True, slots=True)
class GatewayCapabilities:
    """Behavior that differs between ABB Welcome gateway families."""

    probe_port: int
    approval_method: str
    admin_available: bool
    topology_refresh: bool
    model: str
    default_unlock_strategy: str


GATEWAY_CAPABILITIES = {
    GATEWAY_PROFILE_WEB_ADMIN: GatewayCapabilities(
        probe_port=443,
        approval_method="cgi",
        admin_available=True,
        topology_refresh=True,
        model="IP Gateway (MRANGE)",
        default_unlock_strategy=UNLOCK_STRATEGY_HYBRID,
    ),
    GATEWAY_PROFILE_APP_MANAGED: GatewayCapabilities(
        probe_port=SIP_PORT_TLS,
        approval_method="automatic_acl",
        admin_available=False,
        topology_refresh=False,
        model="App-managed indoor station",
        default_unlock_strategy=UNLOCK_STRATEGY_STANDARD,
    ),
    GATEWAY_PROFILE_SMARTAP_LOCAL: GatewayCapabilities(
        probe_port=1883,
        approval_method="none",
        admin_available=False,
        topology_refresh=False,
        model="Smart Access Point (local API)",
        default_unlock_strategy=UNLOCK_STRATEGY_STANDARD,
    ),
}


def gateway_profile(data: Mapping[str, object]) -> str:
    """Return a supported persisted profile, defaulting only legacy entries."""
    value = data.get(CONF_GATEWAY_PROFILE)
    if value is None or value == "":
        return GATEWAY_PROFILE_WEB_ADMIN
    if not isinstance(value, str) or value not in GATEWAY_CAPABILITIES:
        raise ValueError(f"Unsupported ABB Welcome gateway profile: {value!r}")
    return value


def gateway_capabilities(data: Mapping[str, object]) -> GatewayCapabilities:
    """Return capabilities for a config-entry-like data mapping."""
    return GATEWAY_CAPABILITIES[gateway_profile(data)]


def unlockable_station_ids(doors: object) -> tuple[str, ...]:
    """Return stable station IDs for doors that may expose unlock controls."""
    if not isinstance(doors, list):
        return ()
    station_ids: list[str] = []
    for door in doors:
        if not isinstance(door, Mapping) or door.get("can_unlock") is False:
            continue
        station_type = str(door.get("type", "")).strip()
        if station_type and station_type != "1":
            continue
        station_id = str(door.get("station_id", "")).strip()
        if station_id and station_id not in station_ids:
            station_ids.append(station_id)
    return tuple(station_ids)


def normalized_unlock_routing(
    data: Mapping[str, object], options: Mapping[str, object]
) -> tuple[str, str]:
    """Return a safe strategy and explicit hybrid-fast station ID."""
    capabilities = gateway_capabilities(data)
    strategy = str(
        options.get(CONF_UNLOCK_STRATEGY, capabilities.default_unlock_strategy)
    )
    if strategy not in UNLOCK_STRATEGIES:
        strategy = capabilities.default_unlock_strategy

    if gateway_profile(data) != GATEWAY_PROFILE_APP_MANAGED:
        # Preserve legacy MRANGE behavior: hybrid uses the first stored door.
        return strategy, ""

    station_ids = unlockable_station_ids(data.get("doors"))
    selected = str(options.get(CONF_DEFAULT_UNLOCK_STATION_ID, "")).strip()
    selected_is_valid = bool(selected and selected in station_ids)

    if strategy == UNLOCK_STRATEGY_FAST and len(station_ids) > 1:
        return UNLOCK_STRATEGY_STANDARD, ""
    if strategy == UNLOCK_STRATEGY_HYBRID and not selected_is_valid:
        return UNLOCK_STRATEGY_STANDARD, ""
    return strategy, selected if selected_is_valid else ""


def topology_refresh_error(data: Mapping[str, object]) -> str | None:
    """Return the user-facing refresh limitation, or None when supported."""
    if gateway_capabilities(data).topology_refresh:
        return None
    if gateway_profile(data) == GATEWAY_PROFILE_SMARTAP_LOCAL:
        return SMARTAP_TOPOLOGY_REFRESH_ERROR
    return APP_MANAGED_TOPOLOGY_REFRESH_ERROR


def topology_refresh_action(
    data: Mapping[str, object], *, explicitly_targeted: bool = False
) -> str:
    """Return whether refresh should run, skip, or raise for an entry."""
    if topology_refresh_error(data) is None:
        return TOPOLOGY_REFRESH_ACTION_REFRESH
    if explicitly_targeted:
        return TOPOLOGY_REFRESH_ACTION_ERROR
    return TOPOLOGY_REFRESH_ACTION_SKIP


# An app-managed M2240x Wi-Fi indoor station without an IP gateway lists no
# outdoor stations in its ACL. Its doors are learned instead from the From
# user of each station's first ring INVITE and stored with this marker.
DOOR_LEARNED_FROM_RING = "learned_from_ring"
# Pairing-time [network] localid, kept for doors learned later.
CONF_ACL_LOCAL_ID = "acl_local_id"


def learns_doors_from_ring(data: Mapping[str, object]) -> bool:
    """Return whether this entry adds doors from incoming rings.

    Only app-managed entries whose stored doors all came from rings qualify,
    so an entry with ACL-listed doors never changes its topology this way.
    """
    try:
        if gateway_profile(data) != GATEWAY_PROFILE_APP_MANAGED:
            return False
    except ValueError:
        return False
    doors = data.get("doors") or []
    if not isinstance(doors, list):
        return False
    return all(
        isinstance(door, Mapping) and door.get(DOOR_LEARNED_FROM_RING) is True
        for door in doors
    )


def doors_with_ring_station(
    data: Mapping[str, object], station_id: str
) -> list[dict[str, object]] | None:
    """Return the door list with a station learned from a ring, or None.

    None means nothing changes: the entry does not learn doors, the caller
    has no station ID, or that station is already known.
    """
    station_id = str(station_id or "").strip()
    sip_domain = str(data.get("sip_domain") or "").strip()
    if not station_id or not sip_domain or not learns_doors_from_ring(data):
        return None
    doors = [dict(door) for door in data.get("doors") or []]
    if any(str(door.get("station_id", "")).strip() == station_id for door in doors):
        return None
    door: dict[str, object] = {
        "name": f"Door ({station_id})",
        "address": f"sip:{station_id}@{sip_domain}",
        "station_id": station_id,
        "body": "1",
        "index": len(doors),
        DOOR_LEARNED_FROM_RING: True,
    }
    local_id = str(data.get(CONF_ACL_LOCAL_ID) or "").strip()
    if local_id:
        door["local_id"] = local_id
    return [*doors, door]


def door_requires_ring(door: Mapping[str, object]) -> bool:
    """Return whether this door accepts calls and unlocks only during a ring.

    The Wi-Fi indoor stations whose doors are learned from rings reject a
    call that HA starts, so live view and opening need the door's own call.
    """
    return isinstance(door, Mapping) and door.get(DOOR_LEARNED_FROM_RING) is True
