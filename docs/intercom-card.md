# ABB Welcome Intercom card

The ABB Welcome Intercom card is a Lovelace custom card for an ABB Welcome
camera. It provides user-initiated live video, street audio, talkback,
ringing indication, and a separately confirmed door unlock action. The expandable call history is independent of Live.

## Configure the card

The integration registers the card when an ABB config entry loads. Refresh the
dashboard, add **ABB Welcome Intercom**, and choose an ABB camera. The editor
offers an optional title, unlock button, ring sensor and station identifier,
how the **Talk** button works (`talk_mode`), whether Live starts with sound
(`start_with_sound`), and **Appearance** (**Aspetto** in Italian).
The browser console logs the loaded card version.

Home Assistant loads the card's module on
every dashboard page for every user while an ABB Welcome entry is loaded,
whether or not a dashboard uses the card.

The card's text is in English and Italian. Every other Home Assistant
language shows the English text.

The automatic suggestions use the integration's entity metadata to avoid
guessing across stations. An explicit `unlock_button` override is intentional:
use it only when the selected button is the door action that belongs to this
card. The confirmation dialog shows the chosen target before it sends the
button press.

If the integration exposes both primary and second-lock buttons for the same station,
automatic discovery intentionally makes no ambiguous choice. Set
`unlock_button` explicitly to the intended lock; this card controls one chosen
lock button at a time.

Example YAML:

```yaml
type: custom:abb-welcome-intercom-card
camera: camera.entry_intercom
name: Entry intercom
unlock_button: button.entry_unlock
ring_sensor: binary_sensor.entry_ringing
talk_mode: toggle        # or hold
start_with_sound: true   # false starts Live muted
skin: panel              # Panel; use compact for Compact, or omit for Standard
```

Entity ids in the example are placeholders. Select entities from the local
installation rather than copying them unchanged.

## Appearance

Choose **Standard**, **Panel** (**Pannello** in Italian), or **Compact**
(**Compatta** in Italian) in the editor's **Appearance** dropdown.
The choice applies only to this card. Standard is the default when `skin` is
omitted. Panel uses `skin: panel`. Its dark buttons and amber icons are adapted
from the design by [@HAREDCASA](https://github.com/HAREDCASA) in the
[dashboard examples in PR #42](https://github.com/rankjie/ha-abb-welcome/pull/42).
Panel is designed for both 320-pixel mobile widths and tablet layouts. It
shows the ringing indicator in the header; Standard shows it over the video.
Panel uses amber for an active microphone, while Standard uses green.
Compact follows the active Home Assistant theme without a separate setting.
It has an edge-to-edge 16:9 video area, a compact row of labelled controls and
a wider central Talk button. It shows the ring
indicator in the header and never displays a photo in standby. Video,
microphone and hold-mode states remain visible in all appearances. The choice
changes presentation only, not backend behavior or the actions performed.

## Live video and audio

Select the black video area or **Live** to start. The video area is also a
keyboard-accessible button. Opening the dashboard does not request a camera
stream or microphone. **Live** becomes **Stop** while a live request,
connection, or playback is active.

The card keeps a fixed layout: the video area is always 16:9 and the button
row (**Live**, **Talk**, **Unlock**) never moves. Status messages, the ring
badge (in Standard) and the unlock confirmation appear over the video instead
of pushing the buttons down. In Panel and Compact, the ring indicator is in
the header unless the card's video area is full screen, where it appears over
the video.

The video area reports these states in plain language:

- `connecting`: the live request is being prepared;
- `waiting for video`: negotiation may still be in progress and no first frame
  is available yet;
- `playing`: video is rendering;
- `buffering`: playback has stalled after it began;
- `paused`: local playback was paused;
- `playback blocked`: the browser prevented playback; select **Play video** in
  the middle of the video;
- `error`: live video could not be established or has timed out.

The initial connection waits up to 15 seconds for a first frame. Once playback
has started, a 10-second stall is treated as an error. These are UI safety
boundaries, not evidence that a physical station or its network is healthy.

Live holds its station open through a Home Assistant websocket subscription
(`abb_welcome/live`) for as long as it runs, with no time limit. **Stop**,
closing the dashboard, or losing the connection to Home Assistant releases the
station. Live ends with a message when the door station hangs up the call,
which ABB stations do on their own call timeout, or when a ring or
**Streaming enabled** window that Live was using closes. Press **Live** to
call the station again.

While Live runs, two buttons sit at the bottom right of the video, as in a
normal video player. The speaker button mutes or unmutes street audio; its
icon shows the current state, and it is disabled while the station sends no
audio. Street audio is independent from the microphone. The full screen button
enlarges the whole video area, including its buttons and messages; on iPhone,
Safari only allows the video itself to go full screen, so the overlays are not
shown there. **Stop** leaves full screen. The browser's own video controls are
not shown.

Live starts with sound unless `start_with_sound` is `false`. If the browser
refuses to autoplay with sound, the card starts muted and says so; select the
speaker button to listen.

The card shows **Ringing** for the selected station while the sensor's
[`ring_status`](reference.md#ring-status) is `ringing`, even after the
five-second notification pulse ends. If Home Assistant answers sooner, the
indicator clears immediately. Older sensors without `ring_status` use the pulse.

During a ring, the gateway's **Ring preview** switch also applies to this
card. With it enabled, opening Live previews the
visitor and starting talkback answers the call. With it disabled, opening Live
can answer, subject to the integration's pickup settings.

Live video can still be useful on HTTP, but browser microphone capture normally
requires HTTPS. On HTTP the card keeps live video available and explains the
microphone restriction. To talk, open Home Assistant at a trusted HTTPS address
such as Nabu Casa, then allow microphone access when prompted.

## Talk

Start Live before using **Talk**. `talk_mode` chooses how the button works:

- `toggle` (default): select **Talk** once to turn the microphone on and again
  to turn it off.
- `hold`: hold the button with a pointer, Space, or Enter to speak; releasing
  it, releasing outside the button, or moving keyboard focus away turns the
  microphone off.

While the microphone is on, Standard shows a green **MIC ON** button. Panel
shows an amber **Microphone on** button; Compact highlights it with the theme's
success color. Both
show **Tap to turn off** or **Release to turn off**, depending on the selected
mode. Turning it off detaches the track while
the same live video and listening session continue. In both modes, leaving the
page, hiding the document, disconnecting Home Assistant, or stopping Live also
turns the microphone off. The microphone is not kept warm in the background.

The card uses Home Assistant's native two-way WebRTC audio. For a camera with
the ABB RTSP backchannel enabled, HA can route the microphone through go2rtc
to the intercom. No audio is captured before Talk is first used. **MIC ON**
means the browser attached a track; it does not prove that the visitor heard
it. A permission denial or microphone error stays shown after the microphone
turns off and can be retried with another press. If the camera or HA
cannot negotiate a microphone channel, Live and listening still work, but Talk
is unavailable. The card does not fall back to the ABB PCM services.
Set `native_talkback: false` in the card YAML to disable the microphone control.

## Unlock confirmation

Unlock is a two-step operation. Select **Unlock**, review the explicit target
in the confirmation prompt, then select **Open**. The initial focus moves to
**Cancel**, so a keyboard user has a safe default action. **Cancel**, Escape,
and the 30-second confirmation timeout return focus to the original Unlock
control only when the user has not already moved focus elsewhere. A successful
busy operation does not take focus away from the user's current control.

When answering a ring, use **Unlock** on the calling station's card. HA can
[open its primary lock](unlocking.md#unlock-strategy) without placing another
call. A different station may require a new call, which the gateway can
refuse while busy.

Do not retry after an uncertain result: an interrupted service response may
still have operated the door. Verify the physical result before taking another
action.

## Call history

Expand **Call history** to see the rings at the selected camera's door among
the gateway's 20 most recent rings in the ABB portal. A door that rings rarely
can show few or none. The card does not load history while collapsed
or open a live stream. Linked photos appear inline as the rows come into view;
turn off **Screenshots** at the top to hide them all and stop pending image reads.
A ring can have an unknown outcome, no photo, or several photos. The integration
uses only explicit ABB event links. If the portal times out while looking up
photos, the card shows the partial result with **Refresh history** available
to try again. This is the portal's recent history, not a Home Assistant archive.

Browsing history requires read access to the selected camera and its ABB
event entity. Loading the photo linked to a call additionally requires read
access to the gateway's image entity. Home Assistant keeps recent row metadata
in memory for up to five minutes so a dashboard refresh can show it, with an
indicator while fetching an update. These cached rows contain no photo bytes.
Photo requests are authenticated separately; closing history or hiding photos
clears the displayed images from the card.

## Accessibility and narrow layouts

All controls retain keyboard focus indicators and reachable names; the video
buttons are named by the action they perform. On narrow screens a long title is
shortened with an ellipsis, and messages over the video are limited to two
lines. The confirmation controls wrap for narrow mobile widths rather than
overflowing the card.

## Tests

Run the Home Assistant service and backend fixtures with `python -m pytest -q`
and the card tests with `node --test tests/frontend/*.test.mjs`. The card
fixtures exercise WebRTC signaling, microphone lifecycle, entity discovery,
keyboard controls and unlock confirmation with simulated browser and HA APIs.
