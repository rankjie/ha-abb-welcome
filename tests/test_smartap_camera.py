"""The Smart AP camera: one per outdoor station, live only while it rings.

The Smart AP cannot be called for video, so the camera only previews a ring
that the SIP listener holds and never dials.
"""

from __future__ import annotations

import sys
import types
import unittest
from unittest import mock

from test_talk_audio_file import _load_submodule

_SERIAL = "101807A7F04AAA0"


def _entry(*, sip: bool = True, stations: int = 1):
    smartap = _load_submodule("smartap")
    station_list = [
        smartap.OutdoorStation(
            serial=f"{_SERIAL}{index}" if index else _SERIAL,
            name="Front door",
            lock_channel=1,
            call_channel=2,
            lock_state=0,
        )
        for index in range(stations)
    ]
    runtime = types.SimpleNamespace(
        stations=station_list,
        sip_listener=types.SimpleNamespace(host="192.0.2.10") if sip else None,
        camera_door=None,
    )
    return types.SimpleNamespace(
        entry_id="smartap-entry",
        data={"gateway_profile": smartap.SMARTAP_PROFILE, "gateway_uuid": "SMARTAP1"},
        runtime_data=runtime,
    )


class TestSmartApCamera(unittest.TestCase):
    def setUp(self) -> None:
        self.camera = _load_submodule("camera")
        self.enterContext(
            mock.patch.object(self.camera.Camera, "async_write_ha_state", create=True)
        )
        # The entity module needs Home Assistant platforms the stubs lack.
        fake = types.ModuleType("abb_welcome.smartap_entities")
        fake._station_device_info = lambda station: {"identifiers": {station.serial}}
        previous = sys.modules.get(fake.__name__)
        sys.modules[fake.__name__] = fake
        self.addCleanup(
            lambda: sys.modules.__setitem__(fake.__name__, previous)
            if previous is not None
            else sys.modules.pop(fake.__name__, None)
        )
        self.hass = types.SimpleNamespace(
            config_entries=types.SimpleNamespace(
                async_entries=lambda domain: [types.SimpleNamespace(entry_id="smartap-entry")]
            ),
            data={},
        )

    def _setup(self, entry) -> list:
        added: list = []
        coro = self.camera.async_setup_entry(self.hass, entry, added.extend)
        try:
            coro.send(None)
        except StopIteration:
            pass
        return added

    def test_the_station_gets_one_camera_that_never_dials(self) -> None:
        entry = _entry()
        (cam,) = self._setup(entry)

        self.assertIsNone(cam._attr_name)
        self.assertEqual(cam._attr_unique_id, f"SMARTAP1_camera_{_SERIAL.lower()}")
        self.assertEqual(cam._attr_device_info, {"identifiers": {_SERIAL}})
        self.assertIs(entry.runtime_data.camera_door, cam._door)
        self.assertFalse(cam._coordinator.session._may_dial())
        # The local API's door button, not a SIP unlock.
        self.assertEqual(cam._unlock_unique_id, f"{_SERIAL}_open_door")

    def test_the_camera_names_its_door_button_and_ring_sensor_for_the_card(self) -> None:
        (cam,) = self._setup(_entry())
        ids = {
            ("button", f"{_SERIAL}_open_door"): "button.open_door",
            ("binary_sensor", f"{_SERIAL}_ringing"): "binary_sensor.ringing",
        }
        registry = types.SimpleNamespace(
            async_get_entity_id=lambda domain, _platform, unique_id: ids.get(
                (domain, unique_id)
            )
        )
        with mock.patch.object(self.camera.er, "async_get", return_value=registry):
            attrs = cam.extra_state_attributes

        self.assertEqual(attrs["unlock_button_entity_id"], "button.open_door")
        self.assertEqual(attrs["ring_sensor_entity_id"], "binary_sensor.ringing")

    def test_a_ring_sets_the_calling_account_the_stream_takes(self) -> None:
        entry = _entry()
        (cam,) = self._setup(entry)

        entry.runtime_data.camera_door.station_id = "0010101"

        self.assertEqual(cam._station_id(), "0010101")
        self.assertEqual(cam._coordinator.session._door.station_id, "0010101")

    def test_the_stream_is_open_only_during_the_station_s_own_call(self) -> None:
        streaming_state = _load_submodule("streaming_state")
        entry = _entry()
        (cam,) = self._setup(entry)
        calls: set[str] = set()
        self.hass.data[self.camera.DOMAIN] = {entry.entry_id: {
            "sip_listener": types.SimpleNamespace(has_call_with_station=calls.__contains__),
        }}
        entry.runtime_data.camera_door.station_id = "0010101"
        # A live view from the card arms the station also outside a ring.
        streaming_state.acquire_live(self.hass, entry.entry_id, "0010101", "viewer")
        self.addCleanup(streaming_state.disarm, self.hass, entry.entry_id)

        self.assertTrue(cam._ring_only)
        self.assertFalse(cam._stream_allowed())
        message = cam._stream_refused_message()
        self.assertIn("only while it rings", message)
        # Not the gateway text about an indoor station refusing the call.
        self.assertIn("Smart Access Point", message)
        self.assertNotIn("indoor station", message)

        calls.add("0010101")
        self.assertTrue(cam._stream_allowed())

    def test_no_camera_without_a_sip_account(self) -> None:
        self.assertEqual(self._setup(_entry(sip=False)), [])

    def test_no_camera_when_a_ring_cannot_be_assigned(self) -> None:
        self.assertEqual(self._setup(_entry(stations=2)), [])


if __name__ == "__main__":
    unittest.main()
