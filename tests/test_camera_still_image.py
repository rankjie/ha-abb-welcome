"""The camera still image: a live frame of a ring, else the last screenshot.

Live players show the still as a poster while the call is being set up, so a
user who does not want an old screenshot there can turn it off in the options.
While the station rings, a live frame shows who is ringing now.
"""

from __future__ import annotations

import types
import unittest
from unittest import mock

from test_talk_audio_file import _load_submodule

_ENTRY_ID = "entry-1"
_STATION_ID = "100000001"


class TestGatewayStreams(unittest.IsolatedAsyncioTestCase):
    async def test_same_station_on_two_gateways_keeps_independent_streams(self):
        camera = _load_submodule("camera")
        self.enterContext(mock.patch.object(camera.Camera, "async_write_ha_state", create=True))
        entries = [types.SimpleNamespace(entry_id=key) for key in ("first", "second")]
        streams = {}
        saved = {}

        def response():
            response = mock.MagicMock()
            response.__aenter__.return_value = types.SimpleNamespace(
                status=200, read=mock.AsyncMock(return_value=b"")
            )
            return response

        def register(_url, *, params, timeout):
            streams[params["name"]] = params["src"]
            return response()

        def persist(url, *, params, timeout):
            saved[params["name"]] = params["src"]
            return register(url, params=params, timeout=timeout)

        def remove(_url, *, params, timeout):
            # go2rtc returns the stream list with HTTP 200 for a missing src.
            if "src" in params:
                del streams[params["src"]]
            return response()

        session = types.SimpleNamespace(put=persist, patch=register, delete=remove)
        hass = types.SimpleNamespace(
            config_entries=types.SimpleNamespace(async_entries=lambda domain: entries),
            data={
                "go2rtc": types.SimpleNamespace(url="http://go2rtc/", session=session),
                camera.DOMAIN: {},
            },
        )
        cameras = []
        for index, entry in reversed(list(enumerate(entries))):
            hass.data[camera.DOMAIN][entry.entry_id] = {
                "rtsp_proxy": types.SimpleNamespace(running=True, bind_port=18556 + index),
                "lan_rtsp_host": "ha.invalid",
            }
            cam = camera.ABBWelcomeCamera(
                hass=hass, entry_id=entry.entry_id, coordinator=mock.Mock(),
                door=camera.Door("Entry", "sip:1@example.invalid", station_id=_STATION_ID),
                gateway_uuid=f"gateway-{index}", camera_index=None, camera_count=1,
                station_type="1", can_unlock=True, device_info={},
            )
            cam._rtsp = types.SimpleNamespace(url=f"rtsp://127.0.0.1:{2000 + index}/")
            await cam._register_with_go2rtc()
            cameras.append(cam)

        second, first = cameras
        self.assertEqual(len(streams), 2)
        self.assertEqual(first._lan_rtsp_url(), f"rtsp://ha.invalid:18556/abb_{_STATION_ID}")
        second_name = second._lan_rtsp_url().rsplit("/", 1)[1]
        self.assertTrue(second_name.startswith(f"abb_{_STATION_ID}_"))
        self.assertEqual(streams[second_name], "rtsp://127.0.0.1:2001/")
        await second._unregister_from_go2rtc()
        self.assertEqual(streams, {f"abb_{_STATION_ID}": "rtsp://127.0.0.1:2000/"})
        self.assertEqual(saved, {}, "ephemeral RTSP ports must not be persisted")


class TestCameraStillImage(unittest.IsolatedAsyncioTestCase):
    def _camera(
        self,
        entry_options: dict,
        *,
        ringing: bool = False,
        previewing: bool = False,
        preview_before_answer: bool = True,
        frame=None,
        camera_index=None,
        statuses=None,
        go2rtc_available=True,
    ):
        _load_submodule("intercom_dialer")
        _load_submodule("media_pipeline")
        camera_mod = _load_submodule("camera")
        test = self
        self.ringing = ringing
        patcher = mock.patch.multiple(
            camera_mod,
            is_stream_allowed=lambda *_a: test.ringing or previewing,
            is_preview_before_answer=lambda *_a: preview_before_answer,
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.frame_requests = []
        self.registrations = []
        # One status per frame request; the last one repeats.
        statuses = list(statuses or [200 if frame is not None else 500])

        class _Resp:
            def __init__(self, status):
                self.status = status

            async def read(self):
                return frame if self.status == 200 else b""

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_exc):
                return False

        class _Session:
            def get(self, url, **kwargs):
                test.frame_requests.append((url, kwargs["params"]))
                return _Resp(statuses.pop(0) if len(statuses) > 1 else statuses[0])

            def put(self, url, **kwargs):
                test.registrations.append((url, kwargs["params"]))
                return _Resp(200)

            patch = put

        go2rtc = types.SimpleNamespace(url="http://go2rtc/", session=_Session())
        screenshot = types.SimpleNamespace(event_id="old", image_data=b"jpeg-bytes")
        self.screenshots = {_STATION_ID: screenshot}
        coordinator = types.SimpleNamespace(
            data=types.SimpleNamespace(latest_screenshots_by_station=self.screenshots)
        )
        cam = camera_mod.ABBWelcomeCamera.__new__(camera_mod.ABBWelcomeCamera)
        cam.hass = types.SimpleNamespace(
            data={
                camera_mod.DOMAIN: {
                    _ENTRY_ID: {
                        "coordinator": coordinator,
                        # The live frame is opt-in; tests that check it is
                        # off pass ring_live_still=False.
                        "ring_live_still": True,
                        **entry_options,
                    }
                },
                **({"go2rtc": go2rtc} if go2rtc_available else {}),
            }
        )
        cam._entry_id = _ENTRY_ID
        cam._door = types.SimpleNamespace(station_id=_STATION_ID, name="Klatka")
        cam._stream_name = "abb_klatka"
        cam._attr_name = "Klatka"
        cam._rtsp = types.SimpleNamespace(url="rtsp://127.0.0.1:18554/abb_klatka")
        cam._camera_index = camera_index

        class _StreamCoordinator:
            has_pending_call = property(lambda _self: test.ringing)
            ring_frame_requests = 0

        cam._coordinator = _StreamCoordinator()
        cam._coordinator.previewing = previewing
        return cam

    async def test_live_frame_while_the_ring_is_previewed(self) -> None:
        # A previewed ring is no longer a pending INVITE but still rings.
        cam = self._camera({}, previewing=True, frame=b"live-frame")
        self.assertEqual(await cam.async_camera_image(), b"live-frame")

    async def test_live_frame_while_the_station_rings(self) -> None:
        cam = self._camera({}, ringing=True, frame=b"live-frame")
        self.assertEqual(await cam.async_camera_image(), b"live-frame")
        self.assertEqual(
            self.frame_requests,
            [("http://go2rtc/api/frame.jpeg", {"src": "abb_klatka"})],
        )

    async def test_no_frame_when_opening_the_stream_would_answer(self) -> None:
        # Without preview-before-answer, opening the stream picks up the ring.
        cam = self._camera(
            {}, ringing=True, preview_before_answer=False, frame=b"live-frame"
        )
        self.assertEqual(await cam.async_camera_image(), b"jpeg-bytes")
        self.assertEqual(self.frame_requests, [])

    async def test_no_frame_unless_the_live_still_is_turned_on(self) -> None:
        # A preview can take video away from the ABB app (#52), so a still
        # starts one only when the user opted in.
        for kwargs in ({"ringing": True}, {"previewing": True}):
            cam = self._camera(
                {"ring_live_still": False}, frame=b"live-frame", **kwargs
            )
            self.assertEqual(await cam.async_camera_image(), b"jpeg-bytes")
            self.assertEqual(self.frame_requests, [])

    async def test_stream_forgotten_by_go2rtc_is_registered_again(self) -> None:
        # A restarted go2rtc answers 404 until the stream is registered again.
        cam = self._camera({}, ringing=True, frame=b"live-frame", statuses=[404, 200])
        self.assertEqual(await cam.async_camera_image(), b"live-frame")
        self.assertEqual(len(self.registrations), 1)
        self.assertEqual(len(self.frame_requests), 2)

    async def test_registers_again_only_once(self) -> None:
        cam = self._camera({}, ringing=True, frame=b"live-frame", statuses=[404])
        self.assertIsNone(await cam.async_camera_image())
        self.assertEqual(len(self.registrations), 1)
        self.assertEqual(len(self.frame_requests), 2)

    async def test_screenshot_during_a_ring_without_go2rtc(self) -> None:
        cam = self._camera(
            {}, ringing=True, frame=b"live-frame", go2rtc_available=False
        )
        self.assertEqual(await cam.async_camera_image(), b"jpeg-bytes")

    async def test_no_old_screenshot_when_the_live_frame_fails(self) -> None:
        cam = self._camera({}, ringing=True, frame=None)
        self.assertIsNone(await cam.async_camera_image())

    async def test_ring_frame_stays_until_the_ring_screenshot_arrives(self) -> None:
        cam = self._camera({}, ringing=True, frame=b"live-frame")
        await cam.async_camera_image()
        self.ringing = False
        # The ring is over, the portal still has only the earlier visitor.
        self.assertEqual(await cam.async_camera_image(), b"live-frame")
        self.screenshots[_STATION_ID] = types.SimpleNamespace(
            event_id="new", image_data=b"ring-screenshot"
        )
        self.assertEqual(await cam.async_camera_image(), b"ring-screenshot")
        self.assertEqual(len(self.frame_requests), 1)

    async def test_ring_frame_stays_past_a_screenshot_taken_during_the_ring(
        self,
    ) -> None:
        # A screenshot that arrives while the station still rings is older than
        # the next live frame, so the live frame stays the still after the ring.
        cam = self._camera({}, ringing=True, frame=b"live-frame")
        await cam.async_camera_image()
        self.screenshots[_STATION_ID] = types.SimpleNamespace(
            event_id="during", image_data=b"ring-screenshot"
        )
        await cam.async_camera_image()
        self.ringing = False
        self.assertEqual(await cam.async_camera_image(), b"live-frame")

    async def test_empty_live_frame_is_no_frame(self) -> None:
        # go2rtc answers 200 with no body when it cannot open the source.
        cam = self._camera({}, ringing=True, frame=b"")
        self.assertIsNone(await cam.async_camera_image())
        self.ringing = False
        self.assertEqual(await cam.async_camera_image(), b"jpeg-bytes")

    async def test_sub_camera_takes_no_frame_on_a_pending_ring(self) -> None:
        # Only the default camera may take the INVITE; a sub-camera would dial.
        cam = self._camera({}, ringing=True, frame=b"live-frame", camera_index=2)
        self.assertEqual(await cam.async_camera_image(), b"jpeg-bytes")
        self.assertEqual(self.frame_requests, [])

    async def test_failed_live_frame_keeps_no_ring_frame(self) -> None:
        cam = self._camera({}, ringing=True, frame=None)
        await cam.async_camera_image()
        self.ringing = False
        self.assertEqual(await cam.async_camera_image(), b"jpeg-bytes")

    async def test_no_stream_opened_when_not_ringing(self) -> None:
        self.assertEqual(await self._camera({}).async_camera_image(), b"jpeg-bytes")
        self.assertEqual(self.frame_requests, [])

    async def test_last_station_screenshot_is_the_still_by_default(self) -> None:
        self.assertEqual(await self._camera({}).async_camera_image(), b"jpeg-bytes")

    async def test_live_frame_during_a_ring_even_with_the_option_off(self) -> None:
        # The option hides old screenshots; a live frame of the ring is current.
        cam = self._camera(
            {"camera_still_image": False}, ringing=True, frame=b"live-frame"
        )
        self.assertEqual(await cam.async_camera_image(), b"live-frame")

    async def test_no_still_when_the_option_is_off(self) -> None:
        cam = self._camera({"camera_still_image": False})
        self.assertIsNone(await cam.async_camera_image())


if __name__ == "__main__":
    unittest.main()
