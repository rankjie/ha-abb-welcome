# How the gateway handles calls

A successful pairing, a SIP registration, a ring, a video packet and a
physical door release are five different observations. When tracking a
failure, start with the last one you can confirm.

## What talks to what

| Path | What it establishes | What to check next |
| --- | --- | --- |
| MyBuildings → device | The app identity has a certificate. A later ACL update supplies the device's pairing data. | An active app in the portal can still be waiting for approval or the ACL. [Setup](setup.md) describes how to resume it. |
| HA → web-admin gateway | The local admin UI supplies outdoor stations, second-lock flags and relay actuators. | A login can change the origin the gateway accepts for other admin tabs. A failed refresh keeps the last valid list. |
| HA → local SIP registrar | A successful REGISTER makes this contact reachable for incoming requests. | Check for an INVITE at the time of the press. The listener also handles incoming requests during a registration refresh. |
| HA ↔ station via gateway | SIP negotiates the call and media endpoints. UDP carries RTP and RTCP. | Check separately for accepted media lines, the first incoming RTP, then usable video and audio. |
| HA → MyBuildings history | The coordinator polls every 30 seconds and runs a short sequence of extra checks after a local ring. | A late screenshot or call outcome can arrive after the next local ring. A portal outage need not prevent a local call. |

### Device families

- **83342 and related web-admin gateways.** HTTPS/CGI and the SIP listener
  have separate sessions. A failed web login does not diagnose a SIP
  failure. Reaching [port 443][web] does not establish that the authenticated
  device list works. See the [admin-origin report][origin] and
  [relay field tests][relay].
- **M2240x / ASI22.** Use app pairing and local SIP-TLS on 5061. Some panels
  have no HTTPS admin UI. An ACL with no outdoor stations is possible on
  a 2-wire installation. Such entries learn the caller from real rings.
  A learned camera can join its own call but cannot originate surveillance.
  See [pairing retries][pairing] and [ring-only stations][learn]. In a
  [programmable-button test][programmable], a real ring reached the listener,
  but the panel's button press produced no SIP frames. HA cannot turn an
  unobserved press into an event.
- **IP touch with Smart Access Point.** Pair with the [indoor panel][panel], or
  use the [Smart Access Point local API](setup.md#smart-access-point-local-api)
  profile: ring and door over the local API, and with a SIP account on the
  Smart AP's SIP server real-time rings and a live picture while it rings. On the [reported
  IP touch installation][touch], the station acknowledged a normal MESSAGE
  without opening. A configured opener code in a call worked for the primary
  lock. The [separate actuator report][actuator] describes a different
  command path. A working door opener does not establish actuator support.
  See [door opener codes](unlocking.md#door-opener-code).

### What the firmware establishes

The factory trees examined were `ASM04_GW_V6.25_20250513_MP_TIDM365`
(83342) and `ASM04_GW_V1.22_20150514_MP_TIDM365` (83341). Both include
`b2bsip` and Flexisip. Their `usr/app/web/flexisip.conf` enables the
registrar, call forking and the media relay, with transcoding disabled. Both
specify 15 contacts per address of record and a 90-second call-fork timeout.
These are factory settings. Neither number specifies how many clients can
receive video or how long a particular doorbell rings.

The comments next to the factory settings explain several distinctions:

- `fork-late` lets a newly registered contact join an existing fork.
  `fork-one-response` limits the responses forwarded to the caller.
  It does not specify the number of RTP recipients. With
  `fork-no-global-decline`, one declining contact does not decline for all.
- `h264-filtering-bandwidth=256` enables an I-frame-only mode below
  256 kbit/s of advertised session bandwidth. HA's normal media offer and
  answer advertise `b=AS:380`. Check the SDP after any intermediary rewrites
  before inferring what the relay saw. Receiving only keyframes and
  receiving no RTP packets are distinct symptoms.
- The relay is configured to drop RTP telephone events on SIPS calls.
  An opener code sent in a SIP INFO request uses a different path.

There is a separate SDP rewrite in `usr/bin/b2bsip`. The two builds differ:

- In 6.25, `B2bsip::on_request_event` passes INVITEs to
  `rewrite_bandwidth_limits`. With rewriting enabled and the origin host
  and port matching the peer checked by `getDirection`, an offer with
  multiple `m=video` sections can be reduced to the prefix before video
  plus the **second** video section. The code looks for the next video
  boundary and sets session bandwidth `b=AS:200`. It selects by position,
  without testing a resolution. The response handler does not take this
  selection path.
- In 1.22, the same function can set session bandwidth but does not scan
  for multiple video sections.

This is a static comparison of the two executables. It does not show
which leg traversed that code on an installed gateway. An INVITE that
still offers four sizes at HA has not been reduced to one on the way in.
Compare the media lines actually received by each client before using a
gateway-wide resolution rule to explain a missing picture.

The gateway UI parses `getdevicelist` in `getdevicelistResult` in
`usr/app/httpsweb/config.html` (6.25) or `usr/app/web/config.html` (1.22).
Records are separated by semicolons and fields by plus signs. The record
kind, numeric address and name identify each station or relay. The fourth
field, when supplied for an outdoor station, indicates the second lock.
The extra relay flag on 6.25 has a different meaning. A relay and a station
can share an address. Duplicate addresses within a kind or a truncated
recognized record make the whole refresh unreliable. HA keeps its previous
topology and [retries](reference.md#services).

## Incoming call

1. The listener receives an INVITE, reports the ring once and responds with
   provisional signaling. If pickup is allowed, HA arms the matching station.
   The [five-second notification and current ring status](reference.md#ring-status)
   have different lifetimes.
2. Opening the matching camera negotiates audio and one offered video line.
   Unused media lines retain their positions with port zero, as specified by
   [SDP offer/answer](https://www.rfc-editor.org/rfc/rfc3264#section-6).
   The station gets **183 Session Progress** with SDP. Preview stops here.
3. Pickup sends **200 OK** on the same dialog, followed by the remote ACK.
   Without preview, HA performs both steps on opening the camera. The
   [83342][answer-gateway] and [M22403-W][answer-panel] reports explain why
   the provisional answer matters even for immediate pickup. A SIP answer
   alone cannot confirm a picture or working speech.
4. Before pickup, a matching CANCEL ends this invitation. HA acknowledges
   CANCEL and terminates the INVITE with 487. Releasing a preview locally
   returns 480 on this branch. Other devices may still be ringing. After
   pickup, a remote BYE ends the dialog and closes that call's streaming
   window so that a reconnecting player cannot dial back. A late CANCEL
   cannot hang up an answered call.

HA tracks the call by Call-ID and the INVITE transaction by CSeq. A camera
request that loses its pending ring does not place a replacement outbound
call. The 45-second pending window is a local bound. If a preview is still
open then, HA releases its branch with 480. An answered call is unaffected.
A disconnect or local expiry does not tell HA whether another device answered.

### Preview order and video size

[Issue #52][preview] contains several different tests on one installation.
Each row below describes a separate test condition.

| First to preview | Result on that installation |
| --- | --- |
| [Probe contacts only][eight] | Eight contacts on the same SIP account received video concurrently at the same size. Receiving video did not imply early audio. |
| [Welcome app before HA][app-first] | With 352×288 selected in HA, no video RTP reached HA. There were no packets for the decoder to process. |
| [iPhone and iPad before the probes][apps] | Both apps showed video. The probes received 1280×720, with zero packets at 352×288, 640×480 and 1024×600. |
| [HA before the apps][apps] | The apps lost video even when HA selected 1280×720. |

There is no demonstrated universal one-device-per-size rule. HA keeps the
first offered size as the default. To reproduce, compare separate rings with
the app first, HA first, and HA closed. Keep live stills, automatic viewers
and notification snapshots in mind. Each can start a preview. Record the
order, offered and selected sizes and first incoming RTP for each client.
Use the [relay probe](reference.md#ring-relay-probe) only for a dedicated
test ring. It adds contacts and can change the result.

### Missing rings on the 83341

There is both a [working installation][old-ok] and a [report of no incoming
INVITE or portal ring after re-pairing][old-ring]. Outbound video and unlock
worked on the latter. Check the indoor station address, master/slave setting,
app permissions, official app and portal history for the same press. The
[ABB gateway manual][manual] describes the address and app permissions for
the 83342. Confirm the settings on the installed model. With no incoming SIP
or portal evidence, the source of the missing ring remains unresolved.

## Outgoing calls and door controls

- A manual live view starts an INVITE to the selected station. The gateway
  can return 486 during another call or briefly after a release. HA backs off
  after a refusal or timeout. Repeated viewers share the same dialer.
- On the [Camera Interface](https://github.com/rankjie/ha-abb-welcome/issues/10),
  `c:N` reports a camera count. To select a sub-camera, HA sends `d:N` in
  the outgoing surveillance dialog. A timeout or refusal ends that view
  so the default picture cannot be mistaken for the requested one.
  Incoming door calls belong to the primary camera.
- A response must match Call-ID, CSeq number and method. A REGISTER, an
  incoming MESSAGE or the response to CANCEL cannot complete the INVITE.
  A rejected INVITE requires ACK, including an authentication challenge.
  After a provisional answer, an abandoned INVITE gets CANCEL. If acceptance
  wins the race, HA acknowledges the dialog and sends BYE. The remote
  Contact and Record-Route headers determine where in-dialog requests go.
  See [RFC 3261 §9](https://www.rfc-editor.org/rfc/rfc3261#section-9),
  [§12](https://www.rfc-editor.org/rfc/rfc3261#section-12)
  and [§17.1.1.3](https://www.rfc-editor.org/rfc/rfc3261#section-17.1.1.3).
- The bridge carries H.264 and mono PCMA at 8 kHz. A dynamically numbered
  PCMA stream uses its negotiated number on the SIP leg and
  [payload type 8](https://www.rfc-editor.org/rfc/rfc3551#section-6)
  on the local RTSP leg. Telephone events are separate from speech.
  Microphone problems can occur on either leg. Check the [client audio
  backchannel][mic] and the [50-packet/s sender cadence][pacing] separately.
- For the primary lock, HA uses a plain MESSAGE during a [matching
  ring][relay] and keeps that route after answering the call. A [second
  lock during an outgoing call][second], a gateway relay and a configured
  opener code take different paths. See [unlocking](unlocking.md). A SIP
  response cannot attest to physical lock position.

## Local stream lifetime

HA starts a loopback RTSP server for each camera. Its port is temporary.
The [go2rtc streams API](https://github.com/AlexxIT/go2rtc/blob/v1.10.0/internal/streams/api.go)
registers it in memory with PATCH. A PUT also writes the source to the
configuration file. On unload the stream name goes in the `src` parameter
of DELETE. A request with only `name` returns the stream list with HTTP 200
and leaves the old source registered. To verify cleanup, compare the list
before and after unloading just that gateway.

The go2rtc registry is shared even when gateways have separate LAN proxy
ports. Two gateways can both have station `100000001`. Use the
[URL from the camera entity](apple-home.md) to identify the correct stream.

## History and screenshots

The [fast unlock and stale image report][stale] involves two separate paths.
The SIP response cannot invalidate a portal screenshot. Portal history
can arrive in pages that overlap or go backwards. HA uses the
first successful page as its event baseline, then delivers newly seen events
in time order. It retains the latest global image separately from each
station's image. An explicit `belongsTo` link takes priority, including when
its parent arrives on a later poll. For an older image without a link, HA
requires a single plausible station within two minutes. Ambiguous pictures
stay out of station-specific views. The [live still option](calls.md#preview-before-answering)
can show a current preview while the portal catches up.

[manual]: https://library.e.abb.com/public/3dbb7cdeb67d408a85bbe2607d902ef5/ABB-Welcome%20system%2083342%20IP%20gateway%20online_EN_V1.2_20170215.pdf
[origin]: https://github.com/rankjie/ha-abb-welcome/pull/41
[web]: https://github.com/rankjie/ha-abb-welcome/issues/11
[panel]: https://github.com/rankjie/ha-abb-welcome/issues/15#issuecomment-6973000413
[stale]: https://github.com/rankjie/ha-abb-welcome/issues/16
[pacing]: https://github.com/rankjie/ha-abb-welcome/issues/21#issuecomment-5415299673
[programmable]: https://github.com/rankjie/ha-abb-welcome/issues/32#issuecomment-6013987782
[actuator]: https://github.com/rankjie/ha-abb-welcome/issues/33#issuecomment-6173695428
[mic]: https://github.com/rankjie/ha-abb-welcome/issues/46#issuecomment-7023452120
[relay]: https://github.com/rankjie/ha-abb-welcome/issues/47#issuecomment-7172818897
[pairing]: https://github.com/rankjie/ha-abb-welcome/issues/44
[learn]: https://github.com/rankjie/ha-abb-welcome/pull/55
[touch]: https://github.com/rankjie/ha-abb-welcome/issues/45
[answer-gateway]: https://github.com/rankjie/ha-abb-welcome/issues/40#issuecomment-6897004872
[answer-panel]: https://github.com/rankjie/ha-abb-welcome/issues/40#issuecomment-6929125888
[preview]: https://github.com/rankjie/ha-abb-welcome/issues/52
[eight]: https://github.com/rankjie/ha-abb-welcome/issues/52#issuecomment-7257264106
[app-first]: https://github.com/rankjie/ha-abb-welcome/issues/52#issuecomment-7261543352
[apps]: https://github.com/rankjie/ha-abb-welcome/issues/52#issuecomment-7264387010
[old-ok]: https://github.com/rankjie/ha-abb-welcome/issues/17
[old-ring]: https://github.com/rankjie/ha-abb-welcome/issues/53#issuecomment-7355131502
[second]: https://github.com/rankjie/ha-abb-welcome/issues/31#issuecomment-6989379493
