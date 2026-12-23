"""Config flow for ABB Welcome integration."""

from __future__ import annotations

import asyncio
import re
import socket
from datetime import datetime, timedelta, timezone

import voluptuous as vol
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import callback
from homeassistant.data_entry_flow import AbortFlow
from homeassistant.helpers import selector
from homeassistant.helpers.storage import Store

from .const import (
    CONF_ABB_PASSWORD,
    CONF_ACL_LOCAL_ID,
    CONF_ABB_USERNAME,
    CONF_ALLOW_PICKUP,
    CONF_CAMERA_STILL_IMAGE,
    CONF_RING_LIVE_STILL,
    CONF_PREVIEW_BEFORE_ANSWER,
    CONF_RING_VIDEO_SIZE,
    CONF_DEFAULT_UNLOCK_STATION_ID,
    CONF_DTMF_SECOND_LOCK_CODE,
    CONF_DTMF_UNLOCK_CODE,
    CONF_GATEWAY_IP,
    CONF_GATEWAY_PASSWORD,
    CONF_GATEWAY_PROFILE,
    CONF_SMARTAP_PASSWORD,
    CONF_SMARTAP_PORT,
    CONF_SMARTAP_SIP_HOST,
    CONF_SMARTAP_SIP_PASSWORD,
    CONF_SMARTAP_SIP_PORT,
    CONF_SMARTAP_SIP_USERNAME,
    CONF_SMARTAP_USERNAME,
    CONF_GATEWAY_UUID_OVERRIDE,
    CONF_LAN_RTSP_HOST,
    CONF_LAN_RTSP_PORT,
    CONF_LAN_RTSP_PROXY,
    CONF_UNLOCK_STRATEGY,
    DEFAULT_ALLOW_PICKUP,
    DEFAULT_CAMERA_STILL_IMAGE,
    DEFAULT_RING_VIDEO_SIZE,
    DEFAULT_LAN_RTSP_PORT,
    DEFAULT_LAN_RTSP_PROXY,
    DOMAIN,
    DTMF_CODE_PATTERN,
    GATEWAY_CAPABILITIES,
    GATEWAY_CLIENT_TYPES,
    GATEWAY_PROFILE_APP_MANAGED,
    GATEWAY_PROFILE_SMARTAP_LOCAL,
    GATEWAY_PROFILE_WEB_ADMIN,
    RING_VIDEO_SIZES,
    GATEWAY_PROFILES,
    UNLOCK_STRATEGIES,
    UNLOCK_STRATEGY_FAST,
    UNLOCK_STRATEGY_HYBRID,
    UNLOCK_STRATEGY_STANDARD,
    gateway_capabilities,
    gateway_profile,
    unlockable_station_ids,
)
from .portal import (
    AclRevokedError,
    ClientRejectedError,
    GatewayAdminError,
    GatewayWebAdminMissingError,
    PortalError,
    acl_client_permissions,
    acl_local_id,
    acl_relays,
    acl_system_type,
    compute_integrity_code,
    default_client_name,
    derive_identity,
    gateway_authorize,
    gateway_local_info,
    generate_keypair_and_csr,
    list_pairable_devices,
    parse_acl_update,
    poll_acl_update,
    portal_timestamp,
    request_certificate,
    resolve_portal_url,
    send_connect_event,
)
from .pairing_report import PairingReport
from .redaction import get_redacting_logger
from .smartap import (
    DEFAULT_SMARTAP_PORT,
    SMARTAP_SIP_PORT,
    SmartApAuthError,
    SmartApError,
    fetch_configuration,
    smartap_serial,
)

_LOGGER = get_redacting_logger(__name__)
_LOG_PREFIX = "[abb] "


def _log_info(msg: str, *args: object) -> None:
    _LOGGER.info(_LOG_PREFIX + msg, *args)


def _log_error(msg: str, *args: object) -> None:
    _LOGGER.error(_LOG_PREFIX + msg, *args)


POLL_ATTEMPTS = 60
# Roughly five minutes for the user to complete the gateway UI flow.
POLL_ATTEMPTS_MANUAL = 100
# App-managed rounds stay short (the official app waits 90 s per round) and
# end on a form, so the dialog never depends on one late progress event.
APP_MANAGED_POLL_ATTEMPTS = 30
POLL_INTERVAL = 3.0
# The official app's Wi-Fi panel query looks back this far from the request.
ACL_LOOKBACK = timedelta(minutes=5)

DEVICE_KINDS = {
    "com.abb.ispf.client.welcome.gateway": "IP gateway",
    "com.abb.ispf.client.globalip.gateway": "IP gateway",
    "com.abb.ispf.client.welcome.panel": "Wi-Fi indoor station",
}

# A gateway is not known to skip a client without the grant, hence "may".
PERMISSION_EFFECTS = (
    (
        "conversation",
        "Without **Conversation**, door rings may not reach Home Assistant.",
    ),
    (
        "surveillance",
        "Without **Surveillance**, the live view may not work.",
    ),
)
PERMISSION_HINT = (
    "\n\n**Missing permissions.** {effects} Turn {pronoun} on for the app "
    "**{client_name}** where it was approved."
)
# Shown on the confirm step only when it asks for a door opener code.
OPENER_CODE_HINT = (
    "\n\nThis panel opens doors with a door opener code. Enter the code listed "
    "under **3rd party door opener settings** for the outdoor station in the "
    "Smart Access Point. Without it the door buttons are accepted by the panel "
    "but the door stays locked. You can also set it later under **Configure**."
)

# Shown on the confirm step instead of a door list when the ACL lists none.
NO_DOORS_HINT = (
    "No outdoor stations are listed for this device. This is normal for a "
    "Wi-Fi indoor station without an IP gateway: ring the doorbell at each "
    "outdoor station once after setup, and HA adds its door button and "
    "camera from that call."
)

PENDING_PAIRING_STORAGE_VERSION = 1
PENDING_PAIRING_SCHEMA_VERSION = 1
PENDING_PAIRING_STORAGE_KEY = f"{DOMAIN}.pending_app_managed_pairing"
PENDING_PAIRING_ACTION = "pending_pairing_action"
PENDING_PAIRING_ACTION_RESUME = "resume"
PENDING_PAIRING_ACTION_DISCARD = "discard"
PENDING_PAIRING_PHASE_AWAITING_ACL = "awaiting_acl"
PENDING_PAIRING_PHASE_ACL_RECEIVED = "acl_received"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

STEP_PROFILE_DATA_SCHEMA = vol.Schema(
    {
        vol.Required(
            CONF_GATEWAY_PROFILE, default=GATEWAY_PROFILE_WEB_ADMIN
        ): selector.SelectSelector(
            selector.SelectSelectorConfig(
                options=list(GATEWAY_PROFILES),
                translation_key=CONF_GATEWAY_PROFILE,
                mode=selector.SelectSelectorMode.DROPDOWN,
            )
        )
    }
)

STEP_SMARTAP_DATA_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_GATEWAY_IP): str,
        vol.Required(CONF_SMARTAP_PORT, default=DEFAULT_SMARTAP_PORT): vol.All(
            vol.Coerce(int), vol.Range(min=1, max=65535)
        ),
        vol.Required(CONF_SMARTAP_USERNAME): str,
        vol.Required(CONF_SMARTAP_PASSWORD): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
        vol.Optional(CONF_SMARTAP_SIP_USERNAME, default=""): str,
        vol.Optional(CONF_SMARTAP_SIP_PASSWORD, default=""): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
        vol.Optional(CONF_SMARTAP_SIP_HOST, default=""): str,
        vol.Optional(CONF_SMARTAP_SIP_PORT, default=SMARTAP_SIP_PORT): vol.All(
            vol.Coerce(int), vol.Range(min=1, max=65535)
        ),
    }
)

STEP_SMARTAP_REAUTH_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_SMARTAP_PASSWORD): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
    }
)

STEP_SMARTAP_RECONFIGURE_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_GATEWAY_IP): str,
        vol.Required(CONF_SMARTAP_PORT, default=DEFAULT_SMARTAP_PORT): vol.All(
            vol.Coerce(int), vol.Range(min=1, max=65535)
        ),
        vol.Required(CONF_SMARTAP_USERNAME): str,
        vol.Optional(CONF_SMARTAP_PASSWORD, default=""): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
    }
)

STEP_SMARTAP_SIP_SCHEMA = vol.Schema(
    {
        vol.Optional(CONF_SMARTAP_SIP_USERNAME, default=""): str,
        vol.Optional(CONF_SMARTAP_SIP_PASSWORD, default=""): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
        vol.Optional(CONF_SMARTAP_SIP_HOST, default=""): str,
        vol.Optional(CONF_SMARTAP_SIP_PORT, default=SMARTAP_SIP_PORT): vol.All(
            vol.Coerce(int), vol.Range(min=1, max=65535)
        ),
    }
)

STEP_WEB_ADMIN_DATA_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_ABB_USERNAME): str,
        vol.Required(CONF_ABB_PASSWORD): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
        vol.Required(CONF_GATEWAY_IP): str,
        vol.Required(CONF_GATEWAY_PASSWORD): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
        vol.Optional(CONF_GATEWAY_UUID_OVERRIDE, default=""): str,
    }
)

STEP_APP_MANAGED_DATA_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_ABB_USERNAME): str,
        vol.Required(CONF_ABB_PASSWORD): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
        vol.Required(CONF_GATEWAY_IP): str,
        vol.Optional(CONF_GATEWAY_UUID_OVERRIDE, default=""): str,
    }
)

STEP_PENDING_PAIRING_DATA_SCHEMA = vol.Schema(
    {
        vol.Required(
            PENDING_PAIRING_ACTION, default=PENDING_PAIRING_ACTION_RESUME
        ): selector.SelectSelector(
            selector.SelectSelectorConfig(
                options=[
                    PENDING_PAIRING_ACTION_RESUME,
                    PENDING_PAIRING_ACTION_DISCARD,
                ],
                translation_key=PENDING_PAIRING_ACTION,
                mode=selector.SelectSelectorMode.DROPDOWN,
            )
        )
    }
)


class _DeviceChoiceRequired(Exception):
    """Discovery cannot tell which device to pair; the user must choose."""

    def __init__(self, error: str) -> None:
        super().__init__(error)
        self.error = error


def _valid_optional_timestamp(value: object) -> bool:
    """Return whether ``value`` is "" or an aware ISO-8601 timestamp."""
    if not isinstance(value, str):
        return False
    if not value:
        return True
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def _op6_without_uuid(err: GatewayAdminError) -> bool:
    """Return whether the gateway login worked but op=6 gave no UUID."""
    msg = str(err).lower()
    return "missing uuid" in msg or "op=6" in msg


def _gateway_port_reachable(host: str, port: int, timeout: float = 5) -> bool:
    """Return whether the profile-specific setup port is reachable."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class ABBWelcomeConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle the config flow for ABB Welcome."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> "ABBWelcomeOptionsFlow":
        return ABBWelcomeOptionsFlow(config_entry)

    def __init__(self) -> None:
        self._username = ""
        self._password = ""
        self._gateway_ip = ""
        self._gateway_password = ""
        self._portal_url = ""
        self._private_key_pem = b""
        self._cert_pem = b""
        self._cert_username = ""
        self._client_name = ""
        self._sip_username = ""
        self._sip_password = ""
        self._sip_domain = ""
        self._own_uuid = ""
        self._gateway_uuid = ""
        self._gateway_uuid_override = ""
        self._gateway_name = ""
        self._gateway_sid = ""
        self._fingerprint = ""
        self._integrity_eight = ""
        self._integrity_display = ""
        self._doors: list[dict] = []
        self._relays: list[dict[str, str]] = []
        self._system_type = ""
        self._acl_local_id = ""
        self._client_permissions: dict[str, str] = {}
        self._manual_authorize = False
        self._gateway_profile = GATEWAY_PROFILE_WEB_ADMIN
        self._app_authorize_error = ""
        self._connect_count = 0
        self._connect_sent_at: datetime | None = None
        self._resend_connect = False
        self._discovery_status = ""
        self._discovered_devices: dict[str, tuple[str, str]] = {}
        self._pending_pairing_checked = False
        self._pending_pairing: dict[str, object] | None = None
        self._pending_pairing_phase = PENDING_PAIRING_PHASE_AWAITING_ACL
        self._report: PairingReport | None = None
        self._pairing_task: asyncio.Task[str] | None = None
        self._pairing_stage = "gateway_uuid"
        self._pairing_errors: dict[str, str] = {}
        self._credentials_input: dict = {}
        self._poll_task: asyncio.Task[str] | None = None
        self._poll_attempt = 0
        self._abort_reason = ""

    def _pending_store(self) -> Store[dict[str, object]]:
        """Return private storage for the single unfinished app pairing."""
        return Store(
            self.hass,
            PENDING_PAIRING_STORAGE_VERSION,
            PENDING_PAIRING_STORAGE_KEY,
            private=True,
        )

    @staticmethod
    def _valid_pending_pairing(data: object) -> bool:
        """Return whether persisted pending state has the expected shape."""
        if not isinstance(data, dict):
            return False
        required_strings = (
            "gateway_profile",
            "gateway_ip",
            "portal_url",
            "private_key_pem",
            "certificate_pem",
            "client_name",
            "sip_username",
            "own_portal_uuid",
            "gateway_uuid",
            "gateway_name",
            "integrity_eight",
            "integrity_display",
        )
        return (
            data.get("schema_version") == PENDING_PAIRING_SCHEMA_VERSION
            and data.get("gateway_profile") == GATEWAY_PROFILE_APP_MANAGED
            and all(
                isinstance(data.get(key), str) and data[key] for key in required_strings
            )
            and _UUID_RE.fullmatch(str(data["own_portal_uuid"])) is not None
            and _UUID_RE.fullmatch(str(data["gateway_uuid"])) is not None
            and data.get("phase")
            in {
                PENDING_PAIRING_PHASE_AWAITING_ACL,
                PENDING_PAIRING_PHASE_ACL_RECEIVED,
            }
            # Pairing metadata added after the first app-managed release.
            and isinstance(data.get("connect_count", 1), int)
            and _valid_optional_timestamp(data.get("connect_sent_at", ""))
            and isinstance(data.get("discovery_status", ""), str)
            and (
                data.get("phase") != PENDING_PAIRING_PHASE_ACL_RECEIVED
                or (
                    isinstance(data.get("sip_password"), str)
                    and bool(data["sip_password"])
                    and isinstance(data.get("sip_domain"), str)
                    and bool(data["sip_domain"])
                    and isinstance(data.get("doors"), list)
                    and isinstance(data.get("relays", []), list)
                    and all(
                        isinstance(relay, dict)
                        and isinstance(relay.get("name"), str)
                        and bool(relay["name"])
                        and isinstance(relay.get("address"), str)
                        and relay["address"].isascii()
                        and relay["address"].isdigit()
                        for relay in data.get("relays", [])
                    )
                )
            )
        )

    def _pending_pairing_data(self) -> dict[str, object]:
        """Serialize only the identity and state needed to finish pairing."""
        data: dict[str, object] = {
            "schema_version": PENDING_PAIRING_SCHEMA_VERSION,
            "phase": self._pending_pairing_phase,
            "gateway_profile": self._gateway_profile,
            "gateway_ip": self._gateway_ip,
            "portal_url": self._portal_url,
            "private_key_pem": self._private_key_pem.decode(),
            "certificate_pem": self._cert_pem.decode(),
            "client_name": self._client_name,
            "sip_username": self._sip_username,
            "own_portal_uuid": self._own_uuid,
            "gateway_uuid": self._gateway_uuid,
            "gateway_name": self._gateway_name,
            "integrity_eight": self._integrity_eight,
            "integrity_display": self._integrity_display,
            "connect_count": self._connect_count,
            "connect_sent_at": (
                self._connect_sent_at.isoformat() if self._connect_sent_at else ""
            ),
            "discovery_status": self._discovery_status,
        }
        if self._pending_pairing_phase == PENDING_PAIRING_PHASE_ACL_RECEIVED:
            data.update(
                {
                    "sip_password": self._sip_password,
                    "sip_domain": self._sip_domain,
                    "doors": self._doors,
                    "relays": self._relays,
                    "system_type": self._system_type,
                    "acl_local_id": self._acl_local_id,
                    "client_permissions": self._client_permissions,
                }
            )
        return data

    def _restore_pending_pairing(self, data: dict[str, object]) -> None:
        """Restore an unfinished app-managed pairing into this flow."""
        self._gateway_profile = str(data["gateway_profile"])
        self._gateway_ip = str(data["gateway_ip"])
        self._portal_url = str(data["portal_url"])
        self._private_key_pem = str(data["private_key_pem"]).encode()
        self._cert_pem = str(data["certificate_pem"]).encode()
        self._client_name = str(data["client_name"])
        self._sip_username = str(data["sip_username"])
        self._own_uuid = str(data["own_portal_uuid"])
        self._gateway_uuid = str(data["gateway_uuid"])
        self._gateway_uuid_override = self._gateway_uuid
        self._gateway_name = str(data["gateway_name"])
        self._integrity_eight = str(data["integrity_eight"])
        self._integrity_display = str(data["integrity_display"])
        self._pending_pairing_phase = str(data["phase"])
        # State saved before these fields existed was stored after exactly one
        # accepted pairing request, at an unrecorded time, without discovery.
        self._connect_count = int(data.get("connect_count", 1))
        sent_at = str(data.get("connect_sent_at", ""))
        self._connect_sent_at = datetime.fromisoformat(sent_at) if sent_at else None
        self._discovery_status = str(data.get("discovery_status", ""))
        if self._pending_pairing_phase == PENDING_PAIRING_PHASE_ACL_RECEIVED:
            self._sip_password = str(data["sip_password"])
            self._sip_domain = str(data["sip_domain"])
            self._doors = list(data["doors"])
            # Absent from state saved before relays were read from the ACL.
            self._relays = [dict(relay) for relay in data.get("relays", [])]
            # Absent from state saved before the opener-code setup step.
            self._system_type = str(data.get("system_type", ""))
            # Absent from state saved before doors were learned from rings.
            self._acl_local_id = str(data.get("acl_local_id", ""))
            # Absent from state saved before setup reported missing grants.
            self._client_permissions = dict(data.get("client_permissions", {}))

    async def _async_find_pending_pairing(self) -> ConfigFlowResult | None:
        """Offer recovery before accepting credentials for a new identity."""
        if self._gateway_profile == GATEWAY_PROFILE_WEB_ADMIN:
            return None
        if self._pending_pairing_checked:
            return None
        self._pending_pairing_checked = True
        try:
            pending = await self._pending_store().async_load()
        except Exception:  # noqa: BLE001
            _log_error("Could not load pending pairing state (details redacted)")
            return await self.async_step_pending_pairing_invalid()
        if pending is None:
            return None
        if not self._valid_pending_pairing(pending):
            _log_error("Pending pairing state is invalid (contents redacted)")
            return await self.async_step_pending_pairing_invalid()
        self._pending_pairing = pending
        return await self.async_step_pending_pairing()

    async def _async_save_pending_pairing(self) -> None:
        """Persist a sent app-managed request before asking for approval."""
        pending = self._pending_pairing_data()
        await self._pending_store().async_save(pending)
        self._pending_pairing = pending

    async def _async_clear_pending_pairing(self) -> None:
        """Remove recovery state after success or explicit confirmation."""
        await self._pending_store().async_remove()
        self._pending_pairing = None

    async def _check_unique(self, gateway_uuid: str) -> ConfigFlowResult | None:
        if gateway_uuid:
            await self.async_set_unique_id(gateway_uuid)
            self._abort_if_unique_id_configured()
        for entry in self._async_current_entries():
            if entry.data.get(CONF_GATEWAY_IP) == self._gateway_ip:
                return self.async_abort(reason="already_configured")
        return None

    async def async_step_user(self, user_input: dict | None = None) -> ConfigFlowResult:
        """Select the gateway family before collecting credentials."""
        if user_input is not None:
            profile = str(user_input[CONF_GATEWAY_PROFILE])
            if profile not in GATEWAY_CAPABILITIES:
                return self.async_show_form(
                    step_id="user",
                    data_schema=STEP_PROFILE_DATA_SCHEMA,
                    errors={"base": "invalid_profile"},
                )
            self._gateway_profile = profile
            if profile == GATEWAY_PROFILE_SMARTAP_LOCAL:
                return await self.async_step_smartap()
            return await self.async_step_credentials()

        return self.async_show_form(
            step_id="user",
            data_schema=STEP_PROFILE_DATA_SCHEMA,
        )

    async def async_step_smartap(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Connect to the Smart Access Point's local API and read its model."""
        errors: dict[str, str] = {}
        if user_input is not None:
            host = str(user_input[CONF_GATEWAY_IP]).strip()
            port = int(user_input[CONF_SMARTAP_PORT])
            # The Smart AP stores user names in lower case and rejects any
            # other spelling at the MQTT login.
            username = str(user_input[CONF_SMARTAP_USERNAME]).strip().lower()
            password = str(user_input[CONF_SMARTAP_PASSWORD])
            serial, error = await self._async_smartap_serial(
                host, port, username, password
            )
            if error is not None:
                errors["base"] = error
            else:
                await self.async_set_unique_id(serial)
                self._abort_if_unique_id_configured()
                return self.async_create_entry(
                    title=f"Smart Access Point ({host})",
                    data={
                        CONF_GATEWAY_PROFILE: GATEWAY_PROFILE_SMARTAP_LOCAL,
                        CONF_GATEWAY_IP: host,
                        CONF_SMARTAP_PORT: port,
                        CONF_SMARTAP_USERNAME: username,
                        CONF_SMARTAP_PASSWORD: password,
                        CONF_SMARTAP_SIP_USERNAME: str(
                            user_input.get(CONF_SMARTAP_SIP_USERNAME) or ""
                        ).strip(),
                        CONF_SMARTAP_SIP_PASSWORD: str(
                            user_input.get(CONF_SMARTAP_SIP_PASSWORD) or ""
                        ),
                        CONF_SMARTAP_SIP_HOST: str(
                            user_input.get(CONF_SMARTAP_SIP_HOST) or ""
                        ).strip(),
                        CONF_SMARTAP_SIP_PORT: int(
                            user_input.get(CONF_SMARTAP_SIP_PORT) or SMARTAP_SIP_PORT
                        ),
                        "gateway_uuid": serial,
                    },
                )
        return self.async_show_form(
            step_id="smartap",
            data_schema=self.add_suggested_values_to_schema(
                STEP_SMARTAP_DATA_SCHEMA,
                {
                    key: value
                    for key, value in (user_input or {}).items()
                    if key not in (CONF_SMARTAP_PASSWORD, CONF_SMARTAP_SIP_PASSWORD)
                },
            ),
            errors=errors,
        )

    async def _async_smartap_serial(
        self, host: str, port: int, username: str, password: str
    ) -> tuple[str, str | None]:
        """Log in to the local API; return the Smart AP's serial or an error key."""
        try:
            if not host:
                raise SmartApError("empty host")
            config = await self.hass.async_add_executor_job(
                fetch_configuration, host, port, username, password
            )
        except SmartApAuthError:
            return "", "smartap_invalid_auth"
        except SmartApError:
            return "", "smartap_cannot_connect"
        serial = smartap_serial(config)
        return serial, None if serial else "smartap_cannot_connect"

    def _smartap_entry(self) -> ConfigEntry:
        return self.hass.config_entries.async_get_entry(self.context["entry_id"])

    def _async_smartap_saved(
        self, entry: ConfigEntry, data: dict, reason: str
    ) -> ConfigFlowResult:
        # A title the user chose stays; the default follows the address.
        title = entry.title
        if title == f"Smart Access Point ({entry.data.get(CONF_GATEWAY_IP)})":
            title = f"Smart Access Point ({data[CONF_GATEWAY_IP]})"
        self.hass.config_entries.async_update_entry(entry, data=data, title=title)
        # async_schedule_reload is newer than the oldest supported core.
        self.hass.async_create_task(
            self.hass.config_entries.async_reload(entry.entry_id)
        )
        return self.async_abort(reason=reason)

    async def async_step_reauth(self, entry_data: dict) -> ConfigFlowResult:
        """The Smart AP rejected the stored API password."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        entry = self._smartap_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            password = str(user_input[CONF_SMARTAP_PASSWORD])
            serial, error = await self._async_smartap_serial(
                entry.data[CONF_GATEWAY_IP],
                int(entry.data.get(CONF_SMARTAP_PORT, DEFAULT_SMARTAP_PORT)),
                entry.data[CONF_SMARTAP_USERNAME],
                password,
            )
            if error is not None:
                errors["base"] = error
            elif serial != entry.unique_id:
                errors["base"] = "smartap_wrong_device"
            else:
                return self._async_smartap_saved(
                    entry,
                    {**entry.data, CONF_SMARTAP_PASSWORD: password},
                    "reauth_successful",
                )
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=STEP_SMARTAP_REAUTH_SCHEMA,
            description_placeholders={
                "username": str(entry.data.get(CONF_SMARTAP_USERNAME, ""))
            },
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Change the address or the API user of a Smart AP entry."""
        entry = self._smartap_entry()
        if gateway_profile(entry.data) != GATEWAY_PROFILE_SMARTAP_LOCAL:
            return self.async_abort(reason="reconfigure_unsupported")
        errors: dict[str, str] = {}
        if user_input is not None:
            host = str(user_input[CONF_GATEWAY_IP]).strip()
            port = int(user_input[CONF_SMARTAP_PORT])
            username = str(user_input[CONF_SMARTAP_USERNAME]).strip().lower()
            # An empty password field keeps the stored one.
            password = str(user_input.get(CONF_SMARTAP_PASSWORD) or "") or str(
                entry.data.get(CONF_SMARTAP_PASSWORD, "")
            )
            serial, error = await self._async_smartap_serial(
                host, port, username, password
            )
            if error is not None:
                errors["base"] = error
            elif serial != entry.unique_id:
                # Another Smart AP has other stations: that is a new entry.
                errors["base"] = "smartap_wrong_device"
            else:
                return self._async_smartap_saved(
                    entry,
                    {
                        **entry.data,
                        CONF_GATEWAY_IP: host,
                        CONF_SMARTAP_PORT: port,
                        CONF_SMARTAP_USERNAME: username,
                        CONF_SMARTAP_PASSWORD: password,
                    },
                    "reconfigure_successful",
                )
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=self.add_suggested_values_to_schema(
                STEP_SMARTAP_RECONFIGURE_SCHEMA,
                {
                    key: value
                    for key, value in {**entry.data, **(user_input or {})}.items()
                    if key in (CONF_GATEWAY_IP, CONF_SMARTAP_PORT, CONF_SMARTAP_USERNAME)
                },
            ),
            errors=errors,
        )

    async def async_step_credentials(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Collect profile-specific credentials and start pairing."""
        errors: dict[str, str] = {}
        debug_report = ""
        capabilities = GATEWAY_CAPABILITIES[self._gateway_profile]

        pending_result = await self._async_find_pending_pairing()
        if pending_result is not None:
            return pending_result

        if user_input is not None:
            # Errors found by the pairing progress step re-open this form, so
            # keep what was typed for the next attempt.
            self._credentials_input = dict(user_input)
            self._username = user_input[CONF_ABB_USERNAME].strip().lower()
            self._password = user_input[CONF_ABB_PASSWORD]
            self._gateway_ip = user_input[CONF_GATEWAY_IP].strip()
            self._gateway_password = user_input.get(CONF_GATEWAY_PASSWORD, "")
            uuid_raw = user_input.get(CONF_GATEWAY_UUID_OVERRIDE, "").strip().lower()
            if uuid_raw and not _UUID_RE.fullmatch(uuid_raw):
                errors[CONF_GATEWAY_UUID_OVERRIDE] = "invalid_uuid"
            self._gateway_uuid_override = uuid_raw

            if not errors and not capabilities.admin_available:
                self._gateway_uuid = uuid_raw
                abort = await self._check_unique(uuid_raw)
                if abort is not None:
                    return abort

            if not errors:
                reachable = await self.hass.async_add_executor_job(
                    _gateway_port_reachable,
                    self._gateway_ip,
                    capabilities.probe_port,
                )
                if not reachable:
                    errors["base"] = (
                        "sip_tls_unavailable"
                        if not capabilities.admin_available
                        else "cannot_connect"
                    )

            if not errors:
                return await self.async_step_pairing()

        elif self._pairing_errors:
            errors, self._pairing_errors = self._pairing_errors, {}
            debug_report = self._debug_report()

        return self.async_show_form(
            step_id="credentials",
            data_schema=self.add_suggested_values_to_schema(
                (
                    STEP_APP_MANAGED_DATA_SCHEMA
                    if not capabilities.admin_available
                    else STEP_WEB_ADMIN_DATA_SCHEMA
                ),
                self._credentials_input,
            ),
            errors=errors,
            description_placeholders={
                "profile": self._gateway_profile,
                "discovered_devices": (
                    self._device_list()
                    if errors.get("base") == "device_choice_required"
                    else ""
                ),
                "debug_report": debug_report,
            },
        )

    def _device_list(self) -> str:
        """Render the pairable devices discovery listed, for the user to pick."""
        lines = [
            f"- {name or 'Unnamed'} ({DEVICE_KINDS.get(client_type, client_type)}): "
            f"`{uuid}`"
            for uuid, (client_type, name) in sorted(self._discovered_devices.items())
        ]
        return "\n\n**Devices on this account:**\n\n" + "\n".join(lines)

    async def async_step_pending_pairing(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Resume or explicitly discard a persisted app-managed identity."""
        if user_input is not None:
            action = str(user_input[PENDING_PAIRING_ACTION])
            if action == PENDING_PAIRING_ACTION_DISCARD:
                return await self.async_step_discard_pending_pairing()
            if action == PENDING_PAIRING_ACTION_RESUME:
                if self._pending_pairing is None:
                    return await self.async_step_pending_pairing_invalid()
                self._restore_pending_pairing(self._pending_pairing)
                abort = await self._check_unique(self._gateway_uuid)
                if abort is not None:
                    return abort
                if self._pending_pairing_phase == PENDING_PAIRING_PHASE_ACL_RECEIVED:
                    return await self.async_step_confirm()
                self._resend_connect = True
                return await self.async_step_poll_acl()

        pending = self._pending_pairing or {}
        return self.async_show_form(
            step_id="pending_pairing",
            data_schema=STEP_PENDING_PAIRING_DATA_SCHEMA,
            description_placeholders={
                "client_name": str(pending.get("client_name", "")),
                "integrity_code": str(pending.get("integrity_display", "")),
            },
        )

    async def async_step_discard_pending_pairing(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Require confirmation before forgetting a recoverable identity."""
        if user_input is not None:
            try:
                await self._async_clear_pending_pairing()
            except Exception:  # noqa: BLE001
                _log_error("Could not discard pending pairing state")
                return self._abort_with_report("pending_storage_failed")
            self._pending_pairing_checked = True
            return await self.async_step_credentials()
        return self.async_show_form(
            step_id="discard_pending_pairing",
            data_schema=vol.Schema({}),
        )

    async def async_step_pending_pairing_invalid(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Safely handle unreadable or incompatible recovery state."""
        if user_input is not None:
            try:
                await self._async_clear_pending_pairing()
            except Exception:  # noqa: BLE001
                _log_error("Could not reset invalid pending pairing state")
                return self._abort_with_report("pending_storage_failed")
            self._pending_pairing_checked = True
            return await self.async_step_credentials()
        return self.async_show_form(
            step_id="pending_pairing_invalid",
            data_schema=vol.Schema({}),
        )

    def _pairing_report(self) -> PairingReport:
        """Return the debug report shared by every pairing stage of this flow."""
        if self._report is None:
            self._report = PairingReport(
                (_LOGGER, get_redacting_logger(f"{__package__}.portal")),
                f"Home Assistant {HA_VERSION}, profile {self._gateway_profile}",
            )
        return self._report

    def _debug_report(self) -> str:
        """Return the rendered debug report placeholder value."""
        return self._pairing_report().render()

    def _abort_with_report(self, reason: str) -> ConfigFlowResult:
        """Abort and keep the collected debug report visible."""
        return self.async_abort(
            reason=reason,
            description_placeholders={
                "discovered_devices": (
                    self._device_list() if self._discovered_devices else ""
                ),
                "debug_report": self._debug_report(),
            },
        )

    def _log_stage_failure(self, err: Exception) -> None:
        """Record why a pairing stage failed for the debug report."""
        _LOGGER.warning(
            _LOG_PREFIX + "Pairing stage %s failed: %s: %s",
            self._pairing_stage,
            type(err).__name__,
            err,
        )

    def _set_pairing_stage(self, stage: str) -> None:
        """Show the next pairing stage in the progress dialog."""
        self._pairing_stage = stage
        _log_info("Pairing stage: %s", stage)
        self.async_notify_flow_changed()

    def _resolve_gateway_uuid(self) -> None:
        """Determine the gateway UUID before the portal registers a client."""
        capabilities = GATEWAY_CAPABILITIES[self._gateway_profile]

        # Get the gateway UUID from the gateway itself — the portal's
        # discovery event has a race for brand-new identities. If the user
        # supplied an override (some firmware revisions have a broken
        # portalclient.cgi op=6 — see GitHub issue #1), skip the local
        # lookup entirely and trust the value they pasted in. This runs
        # before the certificate request because every certificate registers
        # another client on the portal.
        if not capabilities.admin_available:
            # May be empty; discovery then picks the device.
            self._gateway_uuid = self._gateway_uuid_override
            self._gateway_name = "M2240x / ASI22"
        elif self._gateway_uuid_override:
            self._gateway_uuid = self._gateway_uuid_override
            self._gateway_name = "ABB Welcome Gateway"
        else:
            gw_info = gateway_local_info(self._gateway_ip, self._gateway_password)
            self._gateway_uuid = gw_info["uuid"]
            self._gateway_name = gw_info.get("portalname") or "ABB Welcome Gateway"

    def _ensure_portal_identity(self) -> None:
        """Request a portal certificate unless this flow already holds one."""
        # Retrying after a later failure keeps the identity already issued in
        # this flow so the portal does not collect orphaned clients.
        if self._cert_pem and self._cert_username == self._username:
            _log_info("Reusing the portal certificate issued earlier in this flow")
            return
        self._client_name = default_client_name()
        priv_pem, csr_pem, _ = generate_keypair_and_csr(self._username)

        self._portal_url = resolve_portal_url(self._username)
        self._cert_pem = request_certificate(
            self._portal_url,
            self._username,
            self._password,
            csr_pem,
            self._client_name,
        )
        self._private_key_pem = priv_pem
        self._cert_username = self._username

        identity = derive_identity(self._cert_pem, self._username)
        self._sip_username = identity["sip_username"]
        self._fingerprint = identity["fingerprint_sha1"]
        self._own_uuid = identity["own_portal_uuid"]

    def _match_discovered_device(self) -> None:
        """Pick the device to pair from the account's discovery list.

        The portal accepts a connect for any UUID, so a value that is not a
        device of this account would leave the pairing waiting forever.
        Web-admin gateways only get here when op=6 gave no UUID; they are
        IP gateways, so Wi-Fi indoor stations are not offered for them.
        """
        devices = list_pairable_devices(
            self._portal_url, self._cert_pem, self._private_key_pem
        )
        app_managed = self._gateway_profile == GATEWAY_PROFILE_APP_MANAGED
        if not app_managed:
            devices = {
                uuid: info
                for uuid, info in devices.items()
                if info[0] in GATEWAY_CLIENT_TYPES
            }
        self._discovered_devices = devices
        entered = self._gateway_uuid
        if entered in devices:
            chosen = entered
        elif len(devices) == 1:
            chosen = next(iter(devices))
            if entered:
                _LOGGER.warning(
                    _LOG_PREFIX
                    + "The entered portal UUID is not a pairable device of this "
                    "account; using the only listed device instead"
                )
        elif devices:
            raise _DeviceChoiceRequired("device_choice_required")
        elif entered:
            _LOGGER.warning(
                _LOG_PREFIX
                + "Discovery lists no pairable device; using the entered portal "
                "UUID unverified"
            )
            self._discovery_status = "unverified"
            return
        else:
            raise _DeviceChoiceRequired(
                "device_not_found" if app_managed else "gateway_op6_failed"
            )

        client_type, name = devices[chosen]
        self._gateway_uuid = chosen
        self._discovery_status = client_type
        if name:
            self._gateway_name = name
        _log_info("Pairing with the discovered %s", client_type)

    async def _claim_discovered_device(self) -> bool:
        """Adopt the discovered UUID; return False if it is already set up.

        Runs before any pairing request goes to a device that discovery
        picked, so a configured device never gets a second client.
        """
        await self.async_set_unique_id(self._gateway_uuid)
        return not any(
            entry.unique_id == self._gateway_uuid
            or entry.data.get(CONF_GATEWAY_IP) == self._gateway_ip
            for entry in self._async_current_entries()
        )

    def _send_connect_request(self) -> None:
        """Ask the gateway, through the portal, to list our pairing request."""
        self._integrity_eight, self._integrity_display = compute_integrity_code(
            self._fingerprint
        )
        self._post_connect()

    def _post_connect(self) -> None:
        """Send the pairing request for this flow's identity and record it."""
        status = send_connect_event(
            self._portal_url,
            self._cert_pem,
            self._private_key_pem,
            self._gateway_uuid,
            self._own_uuid,
            self._integrity_eight,
        )
        self._connect_count += 1
        self._connect_sent_at = datetime.now(timezone.utc)
        _log_info(
            "Pairing request %d accepted by the portal (HTTP %s)",
            self._connect_count,
            status,
        )

    def _do_gateway_authorize(self) -> None:
        """Approve our pairing on the gateway via its admin CGI."""
        self._gateway_sid = gateway_authorize(
            self._gateway_ip,
            self._gateway_password,
            self._client_name,
            self._integrity_eight,
        )

    async def async_step_pairing(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Run portal setup and gateway approval with visible progress."""
        if self._pairing_task is None:
            self._pairing_stage = "gateway_uuid"
            self._pairing_task = self.hass.async_create_task(
                self._async_run_pairing()
            )
        if not self._pairing_task.done():
            return self.async_show_progress(
                step_id="pairing",
                progress_action=f"pairing_{self._pairing_stage}",
                progress_task=self._pairing_task,
            )
        task, self._pairing_task = self._pairing_task, None
        return self.async_show_progress_done(next_step_id=task.result())

    async def _async_run_pairing(self) -> str:
        """Pair with the portal and gateway; return the next step id."""
        with self._pairing_report().capture():
            return await self._async_pairing_stages()

    def _pairing_failed(self, error: str) -> str:
        """Return to the credentials form with an error and the report."""
        self._pairing_errors = {"base": error}
        return "credentials"

    async def _async_pairing_stages(self) -> str:
        capabilities = GATEWAY_CAPABILITIES[self._gateway_profile]
        # Phase 1: portal-side setup + send connect event to gateway.
        # Errors here are unrecoverable (we never put a pending request on
        # the gateway), so they go straight back to the form.
        discover = capabilities.approval_method == "automatic_acl"
        op6_fallback = False
        try:
            self._set_pairing_stage("gateway_uuid")
            try:
                await self.hass.async_add_executor_job(self._resolve_gateway_uuid)
            except GatewayAdminError as err:
                if isinstance(err, GatewayWebAdminMissingError) or not (
                    _op6_without_uuid(err)
                ):
                    raise
                # Logged in, but op=6 gave no UUID: the MyBuildings discovery
                # list names the account's gateways instead.
                self._log_stage_failure(err)
                _log_info("Looking up the gateway portal UUID in MyBuildings discovery")
                self._gateway_uuid = ""
                self._gateway_name = "ABB Welcome Gateway"
                discover = op6_fallback = True
            self._set_pairing_stage("certificate")
            await self.hass.async_add_executor_job(self._ensure_portal_identity)
            if discover:
                self._set_pairing_stage("discovery")
                try:
                    await self.hass.async_add_executor_job(
                        self._match_discovered_device
                    )
                except PortalError as err:
                    if not op6_fallback:
                        raise
                    # Typing the UUID still works when discovery is down.
                    self._log_stage_failure(err)
                    return self._pairing_failed("gateway_op6_failed")
                if not await self._claim_discovered_device():
                    self._abort_reason = "already_configured"
                    return "pairing_failed"
            self._set_pairing_stage("connect")
            await self.hass.async_add_executor_job(self._send_connect_request)
        except _DeviceChoiceRequired as err:
            self._log_stage_failure(err)
            return self._pairing_failed(err.error)
        except GatewayAdminError as err:
            msg = str(err).lower()
            self._log_stage_failure(err)
            if isinstance(err, GatewayWebAdminMissingError):
                return self._pairing_failed("gateway_web_admin_missing")
            if "login failed" in msg:
                return self._pairing_failed("gateway_admin_auth_failed")
            return self._pairing_failed("gateway_admin_failed")
        except PortalError as err:
            msg = str(err).lower()
            self._log_stage_failure(err)
            if "401" in msg or "auth" in msg:
                return self._pairing_failed("invalid_auth")
            return self._pairing_failed("unknown")
        except AbortFlow as err:
            # Raised by async_set_unique_id when another flow already pairs
            # this device; the background task must turn it into an abort.
            self._abort_reason = err.reason
            return "pairing_failed"
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Unexpected portal setup error")
            return self._pairing_failed("unknown")

        if capabilities.approval_method == "automatic_acl":
            try:
                await self._async_save_pending_pairing()
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Could not persist pending pairing state")
                self._abort_reason = "pending_storage_failed"
                return "pairing_failed"
            return "poll_acl"

        # Phase 2: auto-approve on the gateway. By this point the connect
        # event was successfully sent, so the gateway has a pending request —
        # recoverable via the manual UI even if our CGI calls fail.
        try:
            self._set_pairing_stage("approve")
            await self.hass.async_add_executor_job(self._do_gateway_authorize)
        except GatewayAdminError as err:
            self._log_stage_failure(err)
            if isinstance(err, GatewayWebAdminMissingError):
                # No web admin at all — manual approval there is impossible.
                return self._pairing_failed("gateway_web_admin_missing")
            if "login failed" in str(err).lower():
                # Wrong admin password — manual flow can't recover.
                return self._pairing_failed("gateway_admin_auth_failed")
            _log_info("Offering manual approval via the gateway web UI")
            self._manual_authorize = True
            return "manual_authorize"
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Unexpected error during auto-approve")
            return self._pairing_failed("unknown")
        return "poll_acl"

    async def async_step_pairing_failed(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Abort after a background pairing stage could not continue."""
        return self._abort_with_report(self._abort_reason)

    async def async_step_manual_authorize(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Show manual-approval instructions when auto-approve fails.

        The pairing request is already on the gateway (the portal connect
        event went through), so the user can finish the approval via the
        gateway's own web UI.
        """
        if user_input is not None:
            return await self.async_step_poll_acl()

        return self.async_show_form(
            step_id="manual_authorize",
            data_schema=vol.Schema({}),
            description_placeholders={
                "gateway_ip": self._gateway_ip,
                "client_name": self._client_name,
                "integrity_code": self._integrity_display,
                "debug_report": self._debug_report(),
            },
        )

    async def async_step_app_authorize(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Resend the pairing request and poll again after a round failed."""
        if user_input is not None:
            self._app_authorize_error = ""
            self._resend_connect = True
            return await self.async_step_poll_acl()

        error = self._app_authorize_error
        return self.async_show_form(
            step_id="app_authorize",
            data_schema=vol.Schema({}),
            errors={"base": error} if error else {},
            description_placeholders={
                "client_name": self._client_name,
                "integrity_code": self._integrity_display,
                "debug_report": self._debug_report() if error else "",
            },
        )

    def _poll_attempts(self) -> int:
        if GATEWAY_CAPABILITIES[self._gateway_profile].approval_method == (
            "automatic_acl"
        ):
            return APP_MANAGED_POLL_ATTEMPTS
        return POLL_ATTEMPTS_MANUAL if self._manual_authorize else POLL_ATTEMPTS

    async def async_step_poll_acl(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Wait for the ACL update produced by pairing, showing each check."""
        if self._poll_task is None:
            self._poll_attempt = 0
            self._poll_task = self.hass.async_create_task(self._async_run_poll_acl())
        if not self._poll_task.done():
            return self.async_show_progress(
                step_id="poll_acl",
                progress_action="poll_acl",
                description_placeholders={
                    "attempt": str(self._poll_attempt),
                    "attempts": str(self._poll_attempts()),
                    "client_name": self._client_name,
                    "integrity_code": self._integrity_display,
                },
                progress_task=self._poll_task,
            )
        task, self._poll_task = self._poll_task, None
        return self.async_show_progress_done(next_step_id=task.result())

    def _poll_attempt_started(self, attempt: int) -> None:
        """Receive poll attempts from the executor thread."""
        self.hass.loop.call_soon_threadsafe(self._show_poll_attempt, attempt)

    def _show_poll_attempt(self, attempt: int) -> None:
        if self._poll_task is None or self._poll_task.done():
            return
        self._poll_attempt = attempt
        self.async_update_progress(attempt / self._poll_attempts())
        self.async_notify_flow_changed()

    async def _async_run_poll_acl(self) -> str:
        """Poll for the ACL update; return the next step id."""
        with self._pairing_report().capture():
            return await self._async_poll_acl_stages()

    async def _async_poll_acl_stages(self) -> str:
        app_managed = (
            GATEWAY_CAPABILITIES[self._gateway_profile].approval_method
            == "automatic_acl"
        )
        poll_args: list[object] = [
            self._portal_url,
            self._cert_pem,
            self._private_key_pem,
            self._own_uuid,
            self._poll_attempts(),
            POLL_INTERVAL,
            self._poll_attempt_started,
        ]
        if app_managed:
            if self._resend_connect:
                self._resend_connect = False
                # Identities saved before discovery existed, or whose
                # discovery was still empty, target an unchecked UUID.
                if self._discovery_status in ("", "unverified"):
                    previous_uuid = self._gateway_uuid
                    try:
                        await self.hass.async_add_executor_job(
                            self._match_discovered_device
                        )
                    except _DeviceChoiceRequired:
                        _log_error("The saved target device is not listed in discovery")
                        self._abort_reason = "saved_device_not_listed"
                        return "pairing_failed"
                    except PortalError as err:
                        _LOGGER.warning(
                            _LOG_PREFIX + "Discovery before resending failed: %s", err
                        )
                        self._app_authorize_error = "resend_failed"
                        return "app_authorize"
                    if (
                        self._gateway_uuid != previous_uuid
                        and not await self._claim_discovered_device()
                    ):
                        self._abort_reason = "already_configured"
                        return "pairing_failed"
                try:
                    await self.hass.async_add_executor_job(self._post_connect)
                except PortalError as err:
                    _LOGGER.warning(
                        _LOG_PREFIX + "Resending the pairing request failed: %s",
                        err,
                    )
                    self._app_authorize_error = "resend_failed"
                    return "app_authorize"
                try:
                    await self._async_save_pending_pairing()
                except Exception:  # noqa: BLE001
                    _LOGGER.exception("Could not persist pending pairing state")
                    self._abort_reason = "pending_storage_failed"
                    return "pairing_failed"
            sent_at = self._connect_sent_at
            _log_info(
                "Pairing requests sent: %d, last %s s ago; discovery check: %s",
                self._connect_count,
                (
                    int((datetime.now(timezone.utc) - sent_at).total_seconds())
                    if sent_at
                    else "unknown"
                ),
                self._discovery_status or "not run",
            )
            if sent_at:
                poll_args += [
                    self._gateway_uuid,
                    portal_timestamp(sent_at - ACL_LOOKBACK),
                ]
        try:
            payload = await self.hass.async_add_executor_job(
                poll_acl_update, *poll_args
            )
        except AclRevokedError:
            _log_error("The device revoked this client instead of pairing it")
            self._abort_reason = "acl_revoked"
            return "pairing_failed"
        except ClientRejectedError as err:
            _LOGGER.warning(_LOG_PREFIX + "ACL polling stopped: %s", err)
            self._abort_reason = "client_rejected"
            return "pairing_failed"
        except Exception:  # noqa: BLE001
            _LOGGER.exception("ACL polling error")
            self._abort_reason = "unknown"
            return "pairing_failed"

        if not payload:
            _LOGGER.warning(
                _LOG_PREFIX + "No ACL update arrived after %d checks",
                self._poll_attempts(),
            )
            if app_managed:
                self._app_authorize_error = "acl_timeout_retry"
                return "app_authorize"
            self._abort_reason = "acl_timeout"
            return "pairing_failed"

        try:
            (
                sip_password,
                sip_domain,
                doors_meta,
            ) = await self.hass.async_add_executor_job(
                parse_acl_update, payload, self._private_key_pem,
                self._sip_username if app_managed else None,
            )
        except PortalError as err:
            # Parse errors can quote ACL content, so only the type is logged.
            _log_error("ACL parse failed (%s)", type(err).__name__)
            self._abort_reason = "acl_parse_failed"
            return "pairing_failed"

        if not app_managed and not doors_meta:
            _log_error("ACL parse failed (no outdoor stations in web-admin ACL)")
            self._abort_reason = "acl_parse_failed"
            return "pairing_failed"

        self._sip_password = sip_password
        self._sip_domain = sip_domain
        self._system_type = acl_system_type(payload)
        self._acl_local_id = acl_local_id(payload)
        self._relays = acl_relays(payload)
        self._client_permissions = acl_client_permissions(payload, self._sip_username)
        _LOGGER.info(
            _LOG_PREFIX + "Pairing grants: conversation=%s, surveillance=%s",
            self._client_permissions["conversation"],
            self._client_permissions["surveillance"],
        )
        if "no" in self._client_permissions.values():
            _LOGGER.warning(
                _LOG_PREFIX
                + "The pairing lacks a grant HA needs; see the setup confirm step"
            )
        self._doors = []
        for idx, d in enumerate(doors_meta):
            door = {
                "name": d["name"],
                "address": d["address"],
                "station_id": d["station_id"],
                "body": "1",
                "index": idx,
            }
            if d.get("local_id"):
                door["local_id"] = d["local_id"]
            if d.get("type"):
                door["type"] = d["type"]
            if d.get("can_unlock") is False:
                door["can_unlock"] = False
            if "second_lock" in d:
                door["second_lock"] = d["second_lock"]
            self._doors.append(door)

        if app_managed:
            self._pending_pairing_phase = PENDING_PAIRING_PHASE_ACL_RECEIVED
            try:
                await self._async_save_pending_pairing()
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Could not persist completed ACL pairing state")
                self._abort_reason = "pending_storage_failed"
                return "pairing_failed"

        return "acl_received"

    async def async_step_acl_received(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Check for an existing entry before confirming the pairing."""
        abort = await self._check_unique(self._gateway_uuid)
        if abort is not None:
            return abort

        return await self.async_step_confirm()

    async def async_step_confirm(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """Show discovered doors and create the entry."""
        code_keys = self._opener_code_keys()
        errors: dict[str, str] = {}
        options: dict[str, str] = {}
        for code_key in code_keys if user_input is not None else ():
            code = str(user_input.get(code_key) or "").strip().upper()
            if not code:
                continue
            if re.fullmatch(DTMF_CODE_PATTERN, code):
                options[code_key] = code
            else:
                errors[code_key] = "invalid_dtmf_code"

        if user_input is not None and not errors:
            entry_data = {
                CONF_GATEWAY_PROFILE: self._gateway_profile,
                CONF_GATEWAY_IP: self._gateway_ip,
                "sip_username": self._sip_username,
                "sip_password": self._sip_password,
                "sip_domain": self._sip_domain,
                "doors": self._doors,
                "gateway_uuid": self._gateway_uuid,
                "own_portal_uuid": self._own_uuid,
                "client_name": self._client_name,
                "portal_url": self._portal_url,
                "private_key_pem": self._private_key_pem.decode(),
                "certificate_pem": self._cert_pem.decode(),
            }
            if self._relays:
                entry_data["relays"] = self._relays
            if not self._doors and self._acl_local_id:
                entry_data[CONF_ACL_LOCAL_ID] = self._acl_local_id
            capabilities = GATEWAY_CAPABILITIES[self._gateway_profile]
            if capabilities.admin_available:
                entry_data["gateway_admin_password"] = self._gateway_password
            result = self.async_create_entry(
                title=f"ABB Welcome ({self._gateway_name})",
                data=entry_data,
                options=options,
            )
            if not capabilities.admin_available:
                try:
                    await self._async_clear_pending_pairing()
                except Exception:  # noqa: BLE001
                    _log_error(
                        "Entry was prepared but pending pairing state could not be "
                        "cleared"
                    )
                    return self._abort_with_report("pending_storage_failed")
            return result

        door_lines = "\n".join(
            f"- {d['name']} (sip:{d['station_id']}@{self._sip_domain})"
            for d in self._doors
        ) or (
            NO_DOORS_HINT
            if self._gateway_profile == GATEWAY_PROFILE_APP_MANAGED
            else ""
        )
        relay_hint = (
            f"\n\nRelays discovered ({len(self._relays)}):\n\n"
            + "\n".join(
                f"- {relay['name']} (address {relay['address']})"
                for relay in self._relays
            )
            if self._relays
            else ""
        )
        return self.async_show_form(
            step_id="confirm",
            data_schema=vol.Schema(
                {
                    vol.Optional(
                        code_key,
                        description={
                            "suggested_value": str(
                                (user_input or {}).get(code_key) or ""
                            )
                        },
                    ): selector.TextSelector()
                    for code_key in code_keys
                }
            ),
            errors=errors,
            description_placeholders={
                "door_count": str(len(self._doors)),
                "door_names": door_lines,
                "relay_hint": relay_hint,
                "sip_username": self._sip_username,
                "sip_domain": self._sip_domain,
                "opener_code_hint": OPENER_CODE_HINT if code_keys else "",
                "permission_hint": self._permission_hint(),
            },
        )

    def _permission_hint(self) -> str:
        """Name the gateway grants this client lacks, if the ACL says so."""
        effects = [
            effect
            for key, effect in PERMISSION_EFFECTS
            if self._client_permissions.get(key) == "no"
        ]
        if not effects:
            return ""
        return PERMISSION_HINT.format(
            effects=" ".join(effects),
            pronoun="them" if len(effects) > 1 else "it",
            client_name=self._client_name,
        )

    def _opener_code_keys(self) -> tuple[str, ...]:
        """Return the opener-code fields this panel's doors need at setup.

        GlobalIP panels acknowledge the MRANGE unlock MESSAGE without opening
        the door, so their setup asks for the code right away.
        """
        if (
            self._gateway_profile != GATEWAY_PROFILE_APP_MANAGED
            or self._system_type != "GlobalIP"
            or not unlockable_station_ids(self._doors)
        ):
            return ()
        if any(door.get("second_lock") is True for door in self._doors):
            return (CONF_DTMF_UNLOCK_CODE, CONF_DTMF_SECOND_LOCK_CODE)
        return (CONF_DTMF_UNLOCK_CODE,)


class ABBWelcomeOptionsFlow(OptionsFlow):
    """Allow the user to change the unlock strategy after setup."""

    def __init__(self, config_entry: ConfigEntry) -> None:
        self._entry = config_entry

    async def async_step_smartap(
        self, user_input: dict | None = None
    ) -> ConfigFlowResult:
        """The only option of a Smart AP entry: its SIP account for rings."""
        current = {**self._entry.data, **self._entry.options}
        if user_input is not None:
            username = str(user_input.get(CONF_SMARTAP_SIP_USERNAME) or "").strip()
            password = str(user_input.get(CONF_SMARTAP_SIP_PASSWORD) or "")
            host = str(user_input.get(CONF_SMARTAP_SIP_HOST) or "").strip()
            stored = (
                str(current.get(CONF_SMARTAP_SIP_USERNAME) or "").strip(),
                str(current.get(CONF_SMARTAP_SIP_HOST) or "").strip(),
            )
            if username and not password and (username, host) == stored:
                # An empty password field keeps the one of the same account.
                password = str(current.get(CONF_SMARTAP_SIP_PASSWORD) or "")
            return self.async_create_entry(
                title="",
                data={
                    CONF_SMARTAP_SIP_USERNAME: username,
                    CONF_SMARTAP_SIP_PASSWORD: password if username else "",
                    CONF_SMARTAP_SIP_HOST: host,
                    CONF_SMARTAP_SIP_PORT: int(
                        user_input.get(CONF_SMARTAP_SIP_PORT) or SMARTAP_SIP_PORT
                    ),
                },
            )
        return self.async_show_form(
            step_id="smartap",
            data_schema=self.add_suggested_values_to_schema(
                STEP_SMARTAP_SIP_SCHEMA,
                {
                    CONF_SMARTAP_SIP_USERNAME: current.get(CONF_SMARTAP_SIP_USERNAME, ""),
                    CONF_SMARTAP_SIP_HOST: current.get(CONF_SMARTAP_SIP_HOST, ""),
                    CONF_SMARTAP_SIP_PORT: current.get(
                        CONF_SMARTAP_SIP_PORT, SMARTAP_SIP_PORT
                    ),
                },
            ),
        )

    async def async_step_init(self, user_input: dict | None = None) -> ConfigFlowResult:
        if gateway_profile(self._entry.data) == GATEWAY_PROFILE_SMARTAP_LOCAL:
            return await self.async_step_smartap()
        errors: dict[str, str] = {}
        is_app_managed = (
            gateway_profile(self._entry.data) == GATEWAY_PROFILE_APP_MANAGED
        )
        station_ids = unlockable_station_ids(self._entry.data.get("doors"))
        station_id_set = set(station_ids)
        multiple_app_doors = is_app_managed and len(station_ids) > 1
        submitted: dict | None = None

        if user_input is not None:
            data = dict(user_input)
            # Set by the Ring preview and Live still switches, not by this form.
            for key in (CONF_PREVIEW_BEFORE_ANSWER, CONF_RING_LIVE_STILL):
                if key in self._entry.options:
                    data[key] = self._entry.options[key]
            submitted = data
            strategy = str(data.get(CONF_UNLOCK_STRATEGY, ""))
            selected_station = str(data.get(CONF_DEFAULT_UNLOCK_STATION_ID, "")).strip()
            if multiple_app_doors and strategy == UNLOCK_STRATEGY_FAST:
                errors["base"] = "fast_multi_door_unsupported"
            if (
                is_app_managed
                and strategy == UNLOCK_STRATEGY_HYBRID
                and selected_station not in station_id_set
            ):
                errors[CONF_DEFAULT_UNLOCK_STATION_ID] = (
                    "invalid_default_unlock_station"
                )
            if not is_app_managed or selected_station not in station_id_set:
                data.pop(CONF_DEFAULT_UNLOCK_STATION_ID, None)
            for code_key in (CONF_DTMF_UNLOCK_CODE, CONF_DTMF_SECOND_LOCK_CODE):
                code = str(data.get(code_key) or "").strip().upper()
                if not code:
                    data.pop(code_key, None)
                elif re.fullmatch(DTMF_CODE_PATTERN, code):
                    data[code_key] = code
                else:
                    errors[code_key] = "invalid_dtmf_code"
            data[CONF_LAN_RTSP_HOST] = str(data.get(CONF_LAN_RTSP_HOST) or "").strip()
            data[CONF_LAN_RTSP_PORT] = int(
                data.get(CONF_LAN_RTSP_PORT) or DEFAULT_LAN_RTSP_PORT
            )
            if not errors:
                return self.async_create_entry(title="", data=data)

        current = (
            submitted.get(CONF_UNLOCK_STRATEGY)
            if submitted is not None
            else self._entry.options.get(
                CONF_UNLOCK_STRATEGY,
                gateway_capabilities(self._entry.data).default_unlock_strategy,
            )
        )
        if multiple_app_doors and current == UNLOCK_STRATEGY_FAST:
            current = UNLOCK_STRATEGY_STANDARD
        strategy_options = list(UNLOCK_STRATEGIES)
        if multiple_app_doors:
            strategy_options.remove(UNLOCK_STRATEGY_FAST)
        current_default_station = str(
            submitted.get(CONF_DEFAULT_UNLOCK_STATION_ID, "")
            if submitted is not None
            else self._entry.options.get(CONF_DEFAULT_UNLOCK_STATION_ID, "")
        ).strip()
        if current_default_station not in station_id_set:
            current_default_station = ""
        current_rtsp_host = (
            submitted.get(CONF_LAN_RTSP_HOST, "")
            if submitted is not None
            else self._entry.options.get(CONF_LAN_RTSP_HOST, "")
        )
        current_rtsp_port = int(
            (
                submitted.get(CONF_LAN_RTSP_PORT, DEFAULT_LAN_RTSP_PORT)
                if submitted is not None
                else self._entry.options.get(CONF_LAN_RTSP_PORT, DEFAULT_LAN_RTSP_PORT)
            )
            or DEFAULT_LAN_RTSP_PORT
        )
        current_rtsp_proxy = bool(
            submitted.get(CONF_LAN_RTSP_PROXY, DEFAULT_LAN_RTSP_PROXY)
            if submitted is not None
            else self._entry.options.get(CONF_LAN_RTSP_PROXY, DEFAULT_LAN_RTSP_PROXY)
        )
        current_allow_pickup = bool(
            submitted.get(CONF_ALLOW_PICKUP, DEFAULT_ALLOW_PICKUP)
            if submitted is not None
            else self._entry.options.get(CONF_ALLOW_PICKUP, DEFAULT_ALLOW_PICKUP)
        )
        current_options = submitted if submitted is not None else self._entry.options
        schema_fields = {
            vol.Required(
                CONF_UNLOCK_STRATEGY, default=current
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=strategy_options,
                    translation_key=CONF_UNLOCK_STRATEGY,
                    mode=selector.SelectSelectorMode.DROPDOWN,
                )
            ),
            **{
                # A suggested value, unlike a default, lets the field be cleared.
                vol.Optional(
                    code_key,
                    description={
                        "suggested_value": str(current_options.get(code_key) or "")
                    },
                ): selector.TextSelector()
                for code_key in (CONF_DTMF_UNLOCK_CODE, CONF_DTMF_SECOND_LOCK_CODE)
            },
            vol.Required(
                CONF_LAN_RTSP_PROXY, default=current_rtsp_proxy
            ): selector.BooleanSelector(),
            vol.Optional(
                CONF_LAN_RTSP_HOST, default=current_rtsp_host
            ): selector.TextSelector(),
            vol.Required(CONF_LAN_RTSP_PORT, default=current_rtsp_port): vol.All(
                vol.Coerce(int), vol.Range(min=1024, max=65535)
            ),
            vol.Required(
                CONF_ALLOW_PICKUP, default=current_allow_pickup
            ): selector.BooleanSelector(),
            vol.Required(
                CONF_RING_VIDEO_SIZE,
                default=current_options.get(
                    CONF_RING_VIDEO_SIZE, DEFAULT_RING_VIDEO_SIZE
                ),
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=list(RING_VIDEO_SIZES),
                    translation_key=CONF_RING_VIDEO_SIZE,
                    mode=selector.SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Required(
                CONF_CAMERA_STILL_IMAGE,
                default=bool(
                    current_options.get(
                        CONF_CAMERA_STILL_IMAGE, DEFAULT_CAMERA_STILL_IMAGE
                    )
                ),
            ): selector.BooleanSelector(),
        }
        if is_app_managed and station_ids:
            door_names = {
                str(door.get("station_id", "")).strip(): str(
                    door.get("name") or door.get("station_id") or "Door"
                )
                for door in self._entry.data.get("doors", [])
                if isinstance(door, dict)
            }
            station_selector = selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=[
                        {
                            "value": station_id,
                            "label": door_names.get(station_id, "Door"),
                        }
                        for station_id in station_ids
                    ],
                    mode=selector.SelectSelectorMode.DROPDOWN,
                )
            )
            if current_default_station:
                schema_fields[
                    vol.Optional(
                        CONF_DEFAULT_UNLOCK_STATION_ID,
                        default=current_default_station,
                    )
                ] = station_selector
            else:
                schema_fields[vol.Optional(CONF_DEFAULT_UNLOCK_STATION_ID)] = (
                    station_selector
                )
        schema = vol.Schema(schema_fields)
        return self.async_show_form(step_id="init", data_schema=schema, errors=errors)
