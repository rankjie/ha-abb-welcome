# Setup and pairing

The short version is in the [README](../README.md#set-up). This page has the details.

## Device profiles

- **Web-admin IP gateway (83342 / MRANGE)** keeps the existing HTTPS/CGI setup.
- **App-managed indoor station (M2240x / ASI22, IP touch)** uses SIP-TLS port
  5061 and MyBuildings app pairing; it never contacts port 443
  or asks for a gateway admin password.
- **Smart Access Point (local API)** talks MQTT to the Smart Access Point on
  your network. It needs no MyBuildings account and gives ring detection and
  door opening; with an optional SIP account also real-time rings and a live
  picture while it rings. See [Smart Access Point local API](#smart-access-point-local-api).

## What to enter

- MyBuildings portal **username**
- MyBuildings portal **password**
- Gateway local **IP address**
- Gateway **web admin password** (web-admin profile only)
- Gateway **Portal UUID** (optional)

Optional: if neither the local `portalclient.cgi` endpoint nor the MyBuildings
discovery list gives the gateway UUID, fill in **Gateway Portal UUID** from the
gateway web admin Portal page or ABB Welcome mobile app, then retry.

## What pairing does

Both profiles:

1. Determine the gateway UUID before anything is registered on MyBuildings.
2. Generate a fresh RSA keypair and request a client certificate from the
   MyBuildings portal. Each certificate appears as an `ha-*` client, so a retry
   in the same setup dialog with the same portal account reuses it.
3. Compute the gateway integrity code from the certificate fingerprint.
4. Send a `welcome.connect` event so the device sees a pending pairing.
5. Poll for the gateway ACL update, decrypt the SIP password, read the door
   list, and create HA entities.

The setup dialog shows which stage is running and counts the ACL checks.

For a web-admin gateway, setup reads the gateway UUID from its CGI (unless an
override was supplied), then logs into the CGI to approve the pending client.
If the CGI returns no UUID, setup takes the IP gateway listed in the MyBuildings
discovery list, or asks you to choose when the account has several.

The gateway remembers the address of the most recent web admin login and
refuses CGI requests sent from any other address. Each integration login, at
setup and whenever it refreshes the door list, sets that address to
`https://<configured gateway address>/`. A web admin tab open under a different
address (`http://` or another hostname) then stops loading data until you log in
again in the browser.

For an app-managed device, setup reads the MyBuildings discovery list with the
new certificate and sends the pairing request to the gateway or Wi-Fi indoor
station listed there, the same way the official app picks its target. An entered
Portal UUID is used when it is in that list. If it is not, and the account has
exactly one device, that device is used instead. With several devices, setup
lists them and asks for one. Setup never calls the local CGI.

A successful web-admin pairing typically completes in under 15 seconds.

For an app-managed device, the integration creates one `ha-*` client, persists
the identity, and waits about 90 seconds for the ACL update. It alternates the
plain ACL query with the query the official app uses for Wi-Fi indoor stations.
M2240x/ASI22 additional apps normally pair automatically when they use the same
MyBuildings account; the M22403-W has no approval screen on the panel. If no
ACL arrives, the dialog shows the client name and integrity code, and **Submit**
sends the pairing request again with the same identity before checking for
another round. An `ha-*` client shown as active in MyBuildings only has a
certificate; it is paired once the device has sent its ACL.

The pending private identity is stored in Home Assistant's private storage. A
later config flow can resume the same certificate, client identity, and
`welcome.connect` request after a browser reload or Home Assistant restart; it
does not consume another client slot. MyBuildings credentials are used only for
the initial certificate request and the password is not stored. The recovery
screen also provides an explicitly confirmed discard path for clients that have
already been removed/unpaired.

## Wi-Fi indoor station without listed outdoor stations

An IP gateway lists its outdoor stations in the pairing record it sends
through MyBuildings. Some M2240x Wi-Fi indoor stations on a 2-wire bus, with no
IP gateway, list none: pairing then finishes with **Doors discovered (0)**.
The integration cannot ask the panel for them, so it learns them from rings.

An empty list is valid only when there are no outdoor station sections.
If a section is present but its SIP address is missing or malformed, or two
stations share a SIP user, setup reports a pairing error. Check the station
list on the device before pairing again.

1. Finish setup. The device gets an **Open door** placeholder button. Pressing
   it fails with a request to ring the doorbell first.
2. Ring the doorbell at each outdoor station once. The ring is reported as
   usual, and the station's SIP user from that call (for example
   `100000001`) becomes a door named **Door (100000001)**.
3. When the call has ended, the entry reloads: the placeholder goes, and each
   learned station gets its door button, camera and ring entities.

Such a panel rejects a call that Home Assistant starts, so a learned door
works only during its own call: while it rings, or while Home Assistant holds
the call it answered (with **Allow pickup** on). Outside that call its door
button is unavailable and its camera refuses to stream, instead of failing
on every attempt. During the ring the door button opens the door the way the
panel's own unlock key does. A door that the unlock strategy opens with a
plain `MESSAGE` and no call (Hybrid's physical default door) keeps its button
available outside a call; whether the panel acts on that message without a
call depends on the panel. The camera's `ring_only` and `door_call_active`
attributes show this state.

Learned doors are stored with the entry and survive restarts. Rename them in
Home Assistant as usual. To forget them, delete the entry and pair again. An
entry whose pairing record lists any outdoor station never learns doors this
way.

Before relying on several doors, check that each physical door creates its own
`Door (<station_id>)` entity (or emits an `abb_welcome_ring` event with its own
`station_id`): each must ring with a distinct SIP user.

## Smart Access Point local API

A Welcome IP Smart Access Point (firmware 6.36 or newer) has a local MQTT API.
This profile uses it instead of MyBuildings. A SIP account on the Smart AP is
optional and adds real-time rings and a camera (see
[Real-time rings over SIP](#real-time-rings-over-sip)).

On the Smart Access Point:

1. Under **Preferences → Connections & APIs → Local API & SIP configuration**,
   turn on **Enable local API and SIP connections**.
2. In the user management, create a user with **API access**.
3. Assign the outdoor stations to that user. The API lists only assigned devices.

In Home Assistant, choose **Smart Access Point (local API)** and enter the Smart
AP's IP address, port **1883**, and the API user's name and password. The name
is stored in lower case: the Smart AP rejects any other spelling at login.
Port 8883 needs a client certificate signed by the Smart AP's own CA; the
certificate you can download from the Smart AP is only that CA and is not
enough, so this profile does not use TLS. Use it on a trusted network.

Each assigned outdoor station becomes a device with:

- an **Open door** button for the default lock,
- a **Door lock** sensor, on while the lock is released,
- a **Ringing** sensor that turns on for five seconds per ring,
- a **Doorbell** event entity. Each ring also fires `abb_welcome_ring` with
  `station_id` set to the station's serial number and `source` set to
  `smartap_sip` (SIP ring) or `smartap_local_api` (local API report),
- with a SIP account, a **camera** that shows the station while it rings,
- with a SIP account, a **Ring in progress** sensor that stays on from the
  ring until it stops ringing, whether another device answered or the ring
  timed out. Its `ring_status` attribute then says `cancelled` when the SIP
  server ended the ring, or `expired` if no end arrived in time.
  Use it to clear a notification when the ring is over; the **Ringing**
  sensor stays the one the intercom card reads.

The Smart Access Point itself becomes a device with diagnostic sensors that
show which connection fails when something stops working:

- **Local API connection**: on while Home Assistant is connected to the local
  API. While it is off, the outdoor station's entities are unavailable.
- **SIP connection** (with a SIP account): on while Home Assistant is
  registered on the SIP server. A closed connection shows at once; a server
  that disappears without closing it, for example on a power cut, can take up
  to about 10 minutes, until the next registration refresh fails.

If the local API cannot be reached when Home Assistant starts, the entry is
not set up yet and both sensors are unavailable until it answers.

There is no call history in this profile. The second lock (`is_secondlock`)
is not supported yet. IP actuators cannot be assigned to an API user on
V6.68, so the local API does not list them.

### Real-time rings over SIP

The local API reports a call only when it has **ended** (hung up or timed
out), once per call and with the same content whether it was answered or
not. Checked on V6.68. Without SIP, the Ringing sensor and the Doorbell
event therefore fire up to about 30 seconds after the bell was pressed.

For rings at the moment the bell is pressed, add a SIP account. Home
Assistant then registers on the Smart AP's SIP server as one more device of
that account. It never answers on its own, so every other device keeps
ringing.

On the Smart Access Point:

1. Under **Local API & SIP configuration**, enable the SIP server with SIP
   protocol **UDP** and media protocol **RTP**, then **Transfer settings to
   all devices**. Forwarding from an indoor station only supports UDP and
   RTP.
2. Under **Create and manage SIP accounts**, create an account for the
   forwarding target, for example `0010102`. Do not use the indoor station's
   own account (for example `0010101`).
3. In the settings of the indoor station that rings, set **SIP mode
   settings** to **Forward call to a SIP client** with that account as the
   forward target. The Smart AP offers this only for some indoor stations; it
   was checked with an IP touch. Outdoor stations other than the IP touch 5
   and IP pushbutton outdoor stations have no SIP mode.

In Home Assistant, enter the account and its password in the Smart Access
Point entry's **Configure** dialog (or when adding the entry). Home
Assistant registers over **TCP** on port 5060, next to the UDP devices.

To use your own PBX (for example Asterisk or MikoPBX) instead, let the indoor
station's calls reach an extension there and enter the PBX as **SIP server**
with its **SIP port**. Left empty, the SIP server is the Smart AP. The PBX must
accept SIP over TCP for that extension. Give Home Assistant an extension that
only the door station calls: every call to it counts as a ring. The picture
while it rings depends on the PBX passing early-media video (H.264) on; the
ring does not need it. Checked with a MikoPBX: the ring arrived at once, the
picture showed before the call was answered, and **Ring in progress** went off
when the call ended. Door opening stays on the Smart AP's local API.

Several devices can register on the same account; the Smart AP rings all
of them and sends them video before the call is answered. Two IQTouch panels
and Home Assistant on one account were checked this way.

With the SIP account set, the outdoor station also gets a **camera**. It
shows the station only while it rings: opening it takes the call's video in
early media (`183 Session Progress`), as the panels do, and never answers,
so the other devices keep ringing until the call ends after about 30
seconds. The Smart AP sends no audio before the call is answered. Talking
from Home Assistant answers the call. Outside a ring the camera has no
picture, because the Smart AP cannot be called for video. Checked on V6.68
with two IQTouch panels and an IP touch ringing at the same time.

The camera names the station's **Open door** button as its unlock button
(`unlock_button_entity_id`). The intercom card's **Unlock** therefore opens
the door over the local API, without answering the call, and the card finds
the station's **Ringing** sensor on its own. A Smart AP entry does not start
the LAN RTSP proxy yet (`lan_rtsp_url` stays empty), so Scrypted does not
discover this camera's video.

The forwarded call comes from the indoor station, not from the outdoor
station that was pressed. With one outdoor station the ring is assigned to
it; with several, the SIP ring cannot be assigned yet and only the local
API's end-of-call report is used.

### Changed password or address

- **API password.** When the Smart AP rejects the API user's password, at
  start or after it was changed on the Smart AP, Home Assistant stops signing
  in and asks for the new one under **Settings → Devices & services**
  (*Reauthentication required*). The new password is checked against the
  Smart AP before it is saved.
- **Address, port or API user.** Use **Reconfigure** in the entry's menu
  (Home Assistant 2024.4 or newer). The settings are checked against the
  Smart AP, and only the same Smart AP is accepted; add another one as a new
  entry. An empty password field keeps the stored password.
- **SIP account.** When the SIP server rejects the account or its password,
  Home Assistant stops signing in and raises a repair. Enter the account
  again in the entry's **Configure** dialog. The local API keeps working in
  the meantime; rings then arrive only when a call has ended.

API topics, all below `wipapi/<user>/`:

| Purpose | Publish | Response |
|---|---|---|
| Model | `configuration/query` (empty) | `configuration/response` |
| Write a datapoint | `datapoint/set` | `datapoint/response` |
| Changes | `heartbeat` (empty, at least every 30 s) | `notification` |

## Busch-Jaeger IP touch 7

For a **Busch-Jaeger IP touch 7** (firmware 3.08) with a Smart Access Point
(V6.66), enter the **touch panel's IP address** in the app-managed profile.
The owner verified pairing, ring detection and live video with
`v1.8.0-dev4`. The panel identifies itself as `GlobalIP` and explicitly
grants HA permission to open the door. [Pairing diagnostics](https://github.com/rankjie/ha-abb-welcome/issues/45#issuecomment-6985603402)

This panel acknowledges the unlock `MESSAGE` of every unlock strategy but
leaves the door locked. It needs the **Door opener code** instead (see
[Door opener code](unlocking.md#door-opener-code)); setup asks for it on the last step
when the panel reports `GlobalIP`. With `v1.8.0-dev6` the owner opened
the primary lock (the outdoor station's Lock-GND output) both during an HA
live view and with no live view open. The subsidiary relay has not been
tested on the device. [Field results](https://github.com/rankjie/ha-abb-welcome/issues/45#issuecomment-7007694606)

On this installation, enabling the Smart AP's SIP server interrupted calls
from the H81381P1-S-03 outdoor station to the indoor panel. Keep it off for
this pairing. [Hardware test results](https://github.com/rankjie/ha-abb-welcome/issues/45#issuecomment-6985197643)

## Checking the door-opening permission

For an app-managed entry, **Download diagnostics** checks the latest retained
pairing record for the panel's system type and this HA client's door-opening
permission. Only share the `pairing_acl` section. A missing record or an
unknown permission leaves the grant unconfirmed.

## Tested hardware

- **ABB 83342 IP Gateway**, firmware `ASM04_GW_V6.25_20250513_MP_TIDM365`,
  system type `mrange`, 3 outdoor stations.
- **ABB M22403-W Wi-Fi indoor station**, firmware
  `ASI22_V1.23_20251225_PP_IMX6SOLO`, system type `ASI22`, 2 outdoor stations.
  Validated with automatic MyBuildings app pairing and recovery, SIP-TLS
  registration after restart, per-station ring detection and unlock, H.264
  video, PCMA/G.711 audio, portal history and screenshots, call pickup, and
  two-way talkback. App-managed door topology refresh remains the documented
  exception and requires re-pairing.
- **Busch-Jaeger IP touch 7**, firmware 3.08, system type `GlobalIP`, behind a
  Smart Access Point V6.66 with one **H81381P1-S-03** outdoor station. Validated
  by its owner with app pairing, ring detection, live video and unlocking the
  primary lock with the door opener code.
- **ABB/Busch-Jaeger Smart Access Point Pro** (D04011), firmware V6.68, with one
  **H81381P1-S-03** outdoor station, local API profile. Model read, ring
  notification and door opening checked on the device. With an IP touch
  forwarding its calls to a SIP account: real-time rings, the camera's live
  picture while it rings (two IQTouch panels and the IP touch kept ringing and
  showing video) and opening the door from the camera's unlock button.

Reports for other models and firmware versions are welcome.
