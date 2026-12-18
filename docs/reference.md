# Reference

## Entities

The integration creates one HA device for the gateway.

For each unlock-capable outdoor station:

- `button.<gateway>_<door_name>` - unlocks that station.
- `camera.<gateway>_<door_name>` - live intercom stream for that station.

Gateway-level entities:

- `switch.<gateway>_streaming_enabled` - arms stream startup for a short window.
  Turning it off tears down active streams/calls.
- `switch.<gateway>_allow_pickup` - allows or refuses incoming-call pickup.
- `switch.<gateway>_ring_preview` - opening the camera during a ring previews
  the call without answering it. See
  [Preview before answering](calls.md#preview-before-answering).
- `switch.<gateway>_live_still` - with Ring preview on, the camera still during
  a ring is a live frame instead of the previous visitor's screenshot.
- `binary_sensor.<gateway>_intercom_ringing` - turns on for five seconds
  after a SIP ring. See [Ring status](#ring-status).
- `image.<gateway>_latest_screenshot` - latest gateway screenshot from event
  history.
- `event.<gateway>_intercom` - ring / call / door-open event entity.
- `sensor.<gateway>_last_event` - latest non-screenshot portal event.
- `sensor.<gateway>_sip_listener` - diagnostic state for the realtime SIP
  listener.
- `button.<gateway>_refresh_events` - manually poll portal event history.

## Ring status

Use the ringing sensor's `ring_status` attribute for the latest incoming call.
It is absent before the first ring. The five-second pulse and the
`abb_welcome_ring` event keep their existing timing. The attribute can change
even while the sensor is off.

| Value | What HA observed |
| --- | --- |
| `ringing` | An incoming INVITE is pending or being previewed. |
| `answered` | HA sent a final acceptance (200 OK). This does not indicate that audio arrived. |
| `cancelled` | The gateway withdrew the invitation. Another device may have answered, or the caller may have stopped ringing. |
| `released` | HA released its preview without answering. Other devices may still be ringing. |
| `disconnected` | The listener lost the connection before an answer. The outcome is unknown. |
| `expired` | The local 45-second ring window elapsed without a final result. |

Use the portal's later call history to distinguish answered and missed calls
when the gateway provides those events. Match `call_id` when following a
specific SIP ring. An outcome from a previous call cannot overwrite a new ring.

## Services

- `abb_welcome.refresh_doors` - re-read outdoor stations and relays from a
  web-admin gateway and reload the entry if the list changed. The entry also
  reads them on every start; if the gateway does not answer, it keeps the
  stored list and retries after 1, 5 and 15 minutes, then hourly.
  App-managed devices return an unsupported error; re-pair after topology
  changes.
- `abb_welcome.arm_streaming` - arm streaming for all stations or one
  `station_id`.
- `abb_welcome.talk_start` - start sending queued microphone audio on the active
  stream.
- `abb_welcome.talk_stop` - stop voice audio and return the talkback leg to
  silence.
- `abb_welcome.talk_pcm16le` - queue base64 PCM16LE microphone audio.
- `abb_welcome.talk_tone` - send a short generated tone for testing.
- `abb_welcome.export_credentials` - export stored SIP/gateway credentials to a
  JSON file for local debugging. This output contains secrets. Admin users
  only; the file must be inside the config directory but not in `www/`, and
  is written with owner-only (0600) permissions.
- `abb_welcome.diagnose_messages` - temporarily publish sanitized inbound SIP
  MESSAGE bodies for protocol investigation. Disabled by default; accepts an
  optional `entry_id` and a `duration` of 0–600 seconds (default 300). Zero stops
  diagnostics, and an integration reload clears the window.
- `abb_welcome.probe_ring_relay` - measure how many devices the gateway sends
  a ringing station's audio and video to. See
  [Ring relay probe](#ring-relay-probe). Admin users only.
- `abb_welcome.talk_audio_file` - play an 8 kHz mono 16-bit PCM WAV file
  through the door station. See [Examples](examples.md).

## Ring event

Every incoming SIP ring fires `abb_welcome_ring` on the Home Assistant event bus.
A Smart Access Point local API entry fires it too, with a `source` field (see
[Smart Access Point local API](setup.md#smart-access-point-local-api)).

Example payload:

```json
{
  "caller_uri": "sip:100000001@ipgw6cce7a2bb673;user=phone",
  "caller_user": "100000001",
  "station_id": "100000001",
  "station": "Outdoor 1",
  "station_name": "Outdoor 1",
  "call_id": "1293890397@192.168.178.112",
  "received_at": 1777723346.1623127
}
```

Automation example:

```yaml
condition:
  - condition: template
    value_template: "{{ trigger.event.data.station_id == '100000001' }}"
```

## Ring relay probe

To check which contacts receive early media, run the action below in
**Developer Tools → Actions**, then ring the door station once and let it
ring until it stops:

```yaml
action: abb_welcome.probe_ring_relay
data:
  test: same_size_short_answer
```

The integration registers extra contacts for its own SIP account (8 by
default, `probes` changes that) and answers the ring from each one, 2.5
seconds apart, without accepting the call. When the ring ends, a notification
lists for every contact which lines it took, how many packets it received and
when the gateway cancelled it. A zero count means no packets reached that
socket during the test. It cannot identify a gateway limit or rule out a
network problem. Other devices can miss video during the probed ring.
Keep HA's camera closed and note which apps were open and when. Compare
[separate rings](gateway-behavior.md#preview-order-and-video-size).

`test` chooses how the contacts answer:

- `same_size_short_answer`: all take audio and the first video size, and
  leave the other offered lines out of the answer.
- `same_size_full_answer`: the same, listing the other lines as rejected.
- `one_size_each`: each contact takes the next offered video size.
- `same_size_no_audio`: all take only the first video size.

The contacts stay registered for up to two minutes after the probe.

## SIP MESSAGE diagnostics

To investigate physical programmable buttons, open **Developer Tools → Events**
and start listening to `abb_welcome_sip_message`. Then run this action in
**Developer Tools → Actions**:

```yaml
action: abb_welcome.diagnose_messages
data:
  duration: 300
```

Press the configured physical button several times, with a few seconds between
presses. Record the press times and the resulting events. Compare different
unused actuator addresses and both buttons. Supplying `entry_id` restricts the
diagnostic window to that integration entry.

Each event contains `entry_id`, `received_at`, `body_bytes`, `body_format`,
`body_redacted`, and a sanitized `body` string. Known SIP commands and supported
button parameters, such as button ID, function and actuator address, remain
readable. Private fields, unknown values and unknown JSON field names are
masked; an unrecognized text body may therefore show only `<redacted>`.
Binary bodies and bodies larger than 4096 bytes are omitted. SIP headers,
authentication data and media keys are not published.

For example, an inbound camera-count MESSAGE produces:

```json
{
  "entry_id": "your-entry-id",
  "received_at": 1791028800.0,
  "body_bytes": 3,
  "body_format": "text",
  "body_redacted": false,
  "body": "c:2"
}
```

This observes messages delivered to the integration's SIP client. It does not
guarantee that the panel sends physical button actions to that client. Confirm
normal doorbell reception before interpreting an empty diagnostic window. The
event is for temporary diagnosis; physical programmable-button automations are
not yet supported.
