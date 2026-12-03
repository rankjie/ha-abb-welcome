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
GATEWAY_PROFILES = (
    GATEWAY_PROFILE_WEB_ADMIN,
    GATEWAY_PROFILE_APP_MANAGED,
)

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
# Off by default: on some gateways a preview takes video away from the ABB app (#52).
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
